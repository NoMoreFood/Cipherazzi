#include "Engine.h"
#include "ApplicationProtocols.h"

#include <algorithm>

namespace Cipherazzi
{
size_t Engine::RdpUdpFlow::memory() const
{
    size_t bytes = sizeof(FlowKey) + sizeof(*this) - sizeof(row) + row.memory();
    for (const auto& side : sides)
        bytes += side.tls.memory() + side.dtls.memory() - sizeof(side.dtls);
    return bytes;
}

struct RdpUdpSetup
{
    uint32_t ack{}, sequence{};
    uint16_t upstream{}, downstream{}, version{1};
    bool response{}, lossy{}, correlation{};
};

static std::optional<RdpUdpSetup> rdpUdpSetup(Bytes bytes)
{
    // Both generations start with the big-endian SYN exchange. Validate MTUs and all optional fields.
    if (bytes.size() < 1132 || bytes.size() > 1232 || !(bytes[7] & 1))
        return {};
    RdpUdpSetup setup;
    const auto flags = be16(bytes, 6);
    setup.response = (flags & 4) != 0;
    setup.lossy = (flags & 0x200) != 0;
    setup.correlation = (flags & 0x800) != 0;
    setup.ack = be32(bytes, 0);
    setup.sequence = be32(bytes, 8);
    setup.upstream = be16(bytes, 12);
    setup.downstream = be16(bytes, 14);
    if ((flags & ~0x1a05) || (!setup.response && setup.ack != UINT32_MAX) ||
        setup.upstream < 1132 || setup.upstream > 1232 || setup.downstream < 1132 || setup.downstream > 1232)
        return {};
    size_t cursor = 16;
    if (setup.correlation)
    {
        if (bytes.size() < cursor + 32 ||
            std::ranges::any_of(bytes.subspan(cursor + 16, 16), [](uint8_t c) { return c != 0; }))
            return {};
        cursor += 32;
    }
    if (flags & 0x1000)
    {
        if (bytes.size() < cursor + 4 || be16(bytes, cursor) != 1)
            return {};
        setup.version = be16(bytes, cursor + 2);
        cursor += 4;
        if (setup.version != 1 && setup.version != 2 && setup.version != 0x101)
            return {};
        if (setup.version == 0x101 && !setup.response)
            cursor += 32;
    }
    if (bytes.size() != std::min(setup.upstream, setup.downstream) ||
        std::ranges::any_of(bytes.subspan(cursor), [](uint8_t c) { return c != 0; }))
        return {};
    return setup;
}

static Bytes rdpSourcePacket(Bytes bytes, uint32_t& sequence)
{
    // Only source packets carry a contiguous piece of the security stream. Skip parity and ACK-only datagrams.
    if (bytes.size() < 16)
        return {};
    const auto flags = be16(bytes, 6);
    if (!(flags & 8) || (flags & ~0x56c))
        return {};
    size_t cursor = 8;
    if (flags & 4)
        cursor += 2 + be16(bytes, cursor);
    if (flags & 0x100)
        cursor += 4;
    if (cursor + 8 >= bytes.size())
        return {};
    sequence = be32(bytes, cursor + 4);
    return bytes.subspan(cursor + 8);
}

static Bytes rdpUdp2Data(std::vector<uint8_t>& packet, uint32_t& sequence)
{
    // Undo the network prefix swap. Ignore dummy packets and use the channel sequence for data ordering.
    if (packet.size() < 8)
        return {};
    std::swap(packet[0], packet[7]);
    const Bytes bytes = packet;
    const auto flags = little16(bytes, 1) & 0xfff;
    if ((bytes[0] & 0x1f) || !(flags & 4) || (flags & ~0x15d) || (flags & 9) == 9)
        return {};
    size_t cursor = 3;
    if (flags & 1)
    {
        if (cursor + 7 > bytes.size())
            return {};
        cursor += 7 + (bytes[cursor + 6] & 15);
    }
    if (flags & 0x40) ++cursor;
    if (flags & 0x100) cursor += 3;
    if (flags & 0x10) cursor += 2;
    cursor += 2;
    if (flags & 8)
    {
        if (cursor + 3 > bytes.size())
            return {};
        const auto sizes = bytes[cursor + 2];
        cursor += 3 + (sizes & 127) + ((sizes & 0x80) ? 4 : 0);
    }
    if (cursor + 2 >= bytes.size())
        return {};
    sequence = little16(bytes, cursor);
    return bytes.subspan(cursor + 2);
}

bool Engine::inspectRdpUdp(const TransportPacket& packet, int64_t timestampUs)
{
    const auto bytes = packet.payload;
    if (packet.truncated || bytes.size() < 8)
        return false;
    const auto setup = rdpUdpSetup(bytes);
    if (!setup && rdpUdp_.empty())
        return false;
    const auto key = FlowKey::make(packet.source, packet.destination);
    auto found = rdpUdp_.find(key);
    if (setup && !setup->response && found != rdpUdp_.end() &&
        (found->second.clientSequence != setup->sequence || found->second.row.source != packet.source))
    {
        const auto& previous = found->second;
        end(previous.row.flowId, previous.row.lastUs, "New RDP-UDP negotiation");
        transportBytes_ -= previous.memory();
        rdpUdp_.erase(found);
        found = rdpUdp_.end();
    }
    const bool created = found == rdpUdp_.end();
    if (created)
    {
        if (!setup)
            return false;
        if (!admitFlow(sizeof(RdpUdpFlow)))
            return true;
        found = rdpUdp_.try_emplace(key).first;
        auto& flow = found->second;
        auto& row = flow.row;
        row.flowId = ++nextId_;
        row.firstUs = row.lastUs = timestampUs;
        row.protocol = Observation::Protocol::RdpUdp;
        row.udp = true;
        row.source = setup->response ? packet.destination : packet.source;
        row.destination = setup->response ? packet.source : packet.destination;
        flow.clientSequence = setup->response ? setup->ack : setup->sequence;
        flow.lossy = setup->lossy;
        flow.version = setup->version;
    }
    auto& flow = found->second;
    auto& row = flow.row;
    const auto before = created ? 0 : flow.memory();
    const bool client = row.source == packet.source;
    Json fields;
    if (setup)
    {
        if (setup->response == client || (setup->response && (setup->ack != flow.clientSequence ||
            setup->version > flow.version || (flow.replied && flow.serverSequence != setup->sequence))))
            return true;
        const auto version = setup->version == 0x101 ? 3 : setup->version;
        if (client)
        {
            flow.lossy = setup->lossy;
            fields["rdp_udp_offered_version"] = version;
            fields["rdp_udp_requested_mode"] = flow.lossy ? "Lossy" : "Reliable";
            fields["rdp_udp_correlation_id_present"] = setup->correlation;
            fields["rdp_udp_cookie_hash_present"] = version == 3;
        }
        else
        {
            flow.version = setup->version;
            flow.serverSequence = setup->sequence;
            flow.replied = true;
            fields["rdp_udp_transport_version"] = version;
        }
        fields[client ? "rdp_udp_client_upstream_mtu" : "rdp_udp_server_upstream_mtu"] = setup->upstream;
        fields[client ? "rdp_udp_client_downstream_mtu" : "rdp_udp_server_downstream_mtu"] = setup->downstream;
    }
    else
    {
        // The SYN+ACK chooses the data format. Missing or reordered reliable fragments must never be joined.
        if (!flow.replied || bytes.size() > 1232)
            return false;
        auto& side = flow.sides[client ? 0 : 1];
        if (side.done || timestampUs - row.firstUs > InspectionWindowUs)
        {
            row.lastUs = std::max(row.lastUs, timestampUs);
            return true;
        }
        const bool modern = flow.version == 0x101;
        std::vector<uint8_t> unwrapped;
        if (modern)
            unwrapped.assign(bytes.begin(), bytes.end());
        uint32_t sequence{};
        const auto payload = modern ? rdpUdp2Data(unwrapped, sequence) : rdpSourcePacket(bytes, sequence);
        if (payload.empty())
            return false;
        auto receive = [&](const Hello& hello)
        {
            if (isTlsHello(hello.type) && hello.client == client)
                recordTransportHello(fields, "rdp_udp_", hello);
        };
        if (flow.lossy)
        {
            if (!DtlsStream::recognizes(payload))
                return false;
            if (!side.dtls.feed(payload, receive))
                side.done = true;
        }
        else
        {
            if (!side.next)
            {
                if (payload[0] != TlsRecordHandshake)
                    return false;
                side.tls.expectTls();
            }
            else if (sequence != *side.next)
                return true;
            side.next = modern ? (sequence + 1) & 0xffff : sequence + 1;
            if (!side.tls.feed(payload, receive))
                side.done = true;
        }
        if (side.done)
        {
            fields = {};
            ++(side.tls.limited() || side.dtls.limited() ? counters_.reassemblyLimit : counters_.malformed);
        }
        if (side.done || !fields.empty())
        {
            side = {};
            side.done = true;
        }
    }

    // Keep a single immutable evidence snapshot for each update of this exchange.
    row.lastUs = std::max(row.lastUs, timestampUs);
    row.loopback |= packet.loopback;
    if (!fields.empty())
    {
        auto evidence = std::make_shared<ProtocolEvidence>();
        if (row.application)
            evidence->fields = row.application->fields;
        else
            evidence->fields = Json::object();
        evidence->fields.update(fields);
        evidence->measure();
        row.application = std::move(evidence);
    }
    const auto after = flow.memory();
    transportBytes_ -= before;
    if (memory() + after > limits_.bytes)
    {
        ++counters_.reassemblyLimit;
        if (!created)
            end(row.flowId, row.lastUs, "RDP-UDP inspection memory limit");
        rdpUdp_.erase(found);
        return true;
    }
    transportBytes_ += after;
    if (!fields.empty())
    {
        auto snapshot = row;
        emit(snapshot, {}, true);
    }
    return true;
}
}
