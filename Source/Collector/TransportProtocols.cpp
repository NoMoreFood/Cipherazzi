#include "Engine.h"
#include "ApplicationProtocols.h"

#include <algorithm>

namespace Cipherazzi
{
using Protocol = Observation::Protocol;

void Engine::publishTransport(TransportFlow& flow)
{
    // Publish a snapshot without retaining a separate copy of the protocol tree for counting packets.
    auto row = flow.row;
    auto evidence = std::make_shared<ProtocolEvidence>(*row.application);
    auto& fields = evidence->fields;
    if (row.protocol == Protocol::Macsec)
    {
        fields["macsec_packets"] = flow.packets;
        fields["macsec_last_packet_number"] = flow.packetNumber;
    }
    else if (row.protocol == Protocol::Sctp)
        fields["sctp_packets"] = flow.packets;
    else
        fields[row.protocol == Protocol::Pptp ? "pptp_packets" : "l2tp_packets"] = flow.packets;
    evidence->measure();
    row.application = std::move(evidence);
    flow.published = row.lastUs;
    emit(row, {}, true);
}

void Engine::noteTransport(const TransportKey& key, int64_t timestampUs, Json fields, bool loopback,
    uint32_t packetNumber)
{
    // Only changed negotiation evidence requires an immediate write on a long-lived channel.
    auto found = transports_.find(key);
    if (found == transports_.end())
    {
        auto evidence = std::make_shared<ProtocolEvidence>();
        evidence->fields = std::move(fields);
        evidence->measure();
        TransportFlow flow;
        auto& row = flow.row;
        row.source = key.path.a;
        row.destination = key.path.b;
        row.protocol = key.protocol;
        row.udp = row.protocol == Protocol::L2tp && row.source.port != 0;
        row.firstUs = row.lastUs = timestampUs;
        row.application = std::move(evidence);
        const auto bytes = row.memory() + sizeof(TransportKey) + sizeof(TransportFlow) - sizeof(Observation);
        if (!admitFlow(bytes))
            return;
        row.flowId = ++nextId_;
        found = transports_.emplace(key, std::move(flow)).first;
        transportBytes_ += bytes;
    }
    auto& flow = found->second;
    auto& row = flow.row;
    row.loopback |= loopback;
    row.lastUs = std::max(row.lastUs, timestampUs);
    ++flow.packets;
    flow.packetNumber = packetNumber;
    bool changed = false;
    if (!fields.empty() && flow.packets > 1)
    {
        const auto& previous = row.application->fields;
        changed = std::ranges::any_of(fields.items(), [&](const auto& item)
        {
            const auto* value = previous.find(item.first);
            return !value || *value != item.second;
        });
        if (changed)
        {
            auto evidence = std::make_shared<ProtocolEvidence>(*row.application);
            evidence->fields.update(fields);
            evidence->measure();
            const auto before = row.application->retainedBytes;
            if (memory() - before + evidence->retainedBytes > limits_.bytes)
            {
                ++counters_.reassemblyLimit;
                return;
            }
            transportBytes_ = transportBytes_ - before + evidence->retainedBytes;
            row.application = std::move(evidence);
        }
    }
    if (flow.packets == 1 || changed || row.lastUs - flow.published >= 5 * MicrosecondsPerSecond)
        publishTransport(flow);
}

void Engine::expireTransports(int64_t timestampUs, bool all)
{
    for (auto it = transports_.begin(); it != transports_.end();)
    {
        auto& flow = it->second;
        if (!all && timestampUs - flow.row.lastUs <= limits_.idleUs)
        {
            ++it;
            continue;
        }
        publishTransport(flow);
        end(flow.row.flowId, flow.row.lastUs, "Transport observation ended");
        transportBytes_ -= flow.row.memory() + sizeof(TransportKey) + sizeof(TransportFlow) - sizeof(Observation);
        it = transports_.erase(it);
    }
    for (auto it = rdpUdp_.begin(); it != rdpUdp_.end();)
    {
        auto& flow = it->second;
        if (!all && timestampUs - flow.row.lastUs <= limits_.idleUs)
        {
            ++it;
            continue;
        }
        end(flow.row.flowId, flow.row.lastUs, "RDP-UDP observation ended");
        transportBytes_ -= flow.memory();
        it = rdpUdp_.erase(it);
    }
}

void Engine::inspectMacsec(Bytes frame, int64_t timestampUs)
{
    // Preserve the Ethernet direction and VLAN domain. The SecTAG can omit the secure channel identifier.
    auto tag = frame;
    std::array<uint16_t, 2> vlans{0xffff, 0xffff};
    if (stripEthernet(tag, &vlans) != EtherTypeMacsec || tag.size() < 6)
        return;
    const auto control = tag[0];
    const bool explicitId = (control & 0x20) != 0;
    const size_t header = explicitId ? 14 : 6;
    const auto shortLength = tag[1];
    if ((control & 0x80) || (explicitId && (control & 0x50)) || shortLength == 1 || shortLength >= 48 ||
        tag.size() < header + (shortLength ? shortLength : 48u) + 16)
    {
        ++counters_.malformed;
        return;
    }
    TransportKey key{};
    key.protocol = Protocol::Macsec;
    key.path.a.family = key.path.b.family = 0;
    std::copy_n(frame.begin() + 6, 6, key.path.a.address.begin());
    std::copy_n(frame.begin(), 6, key.path.b.address.begin());
    key.domain = (static_cast<uint32_t>(vlans[0] & 0xfff) << 20) | ((vlans[1] & 0xfff) << 8) | control;
    if (explicitId)
        key.channel = little64(tag, 6);
    Json fields;
    if (!transports_.contains(key))
    {
        fields["macsec_association_number"] = control & 3;
        fields["macsec_encrypted"] = (control & 8) != 0;
        fields["macsec_changed_text"] = (control & 4) != 0;
        fields["macsec_first_packet_number"] = be32(tag, 2);
        if (explicitId)
            fields["macsec_secure_channel_id"] = hex(tag.subspan(6, 8));
        if (vlans[0] != 0xffff)
        {
            fields["macsec_vlan_ids"] = Json::array({vlans[0]});
            if (vlans[1] != 0xffff)
                fields["macsec_vlan_ids"].push_back(vlans[1]);
        }
    }
    noteTransport(key, timestampUs, std::move(fields), false, be32(tag, 2));
}

void recordTransportHello(Json& fields, const std::string& prefix, const Hello& hello)
{
    // Only the decoded hello supplies algorithms. A transport flag alone does not establish a cipher.
    if (!isTlsHello(hello.type))
        return;
    fields[prefix + "security"] = hello.dtlsVersion ? "DTLS" : "TLS";
    if (hello.client)
    {
        fields[prefix + "offered_versions"] = hello.versions;
        fields[prefix + "offered_ciphers"] = hello.ciphers;
        if (!hello.crypto.offeredGroups.empty())
            fields[prefix + "offered_groups"] = hello.crypto.offeredGroups;
    }
    else if (!hello.retry)
    {
        fields[prefix + "selected_version"] = versionName(hello.dtlsVersion ? hello.dtlsVersion : hello.version);
        fields[prefix + "selected_cipher"] = cipherName(hello.cipher);
        if (!hello.crypto.group.empty())
            fields[prefix + "selected_group"] = hello.crypto.group;
    }
}

static std::string sctpHmac(uint16_t id)
{
    return id == 1 ? "HMAC-SHA-1" : id == 3 ? "HMAC-SHA-256" : hex16(id);
}

static bool sctpParameters(Bytes bytes, Json& fields)
{
    // INIT parameters use four-byte alignment. The final padding may lie outside the chunk length.
    for (unsigned count = 0; !bytes.empty(); ++count)
    {
        if (count >= 128 || bytes.size() < 4)
            return false;
        const auto type = be16(bytes, 0);
        const size_t length = be16(bytes, 2);
        if (length < 4 || length > bytes.size())
            return false;
        const auto value = bytes.subspan(4, length - 4);
        if (type == 0x8004)
        {
            if (value.empty() || value.size() > 128 || value.size() % 2 || fields.contains("sctp_hmac_offers"))
                return false;
            auto algorithms = Json::array();
            for (size_t offset = 0; offset < value.size(); offset += 2)
                algorithms.push_back(sctpHmac(be16(value, offset)));
            fields["sctp_hmac_offers"] = std::move(algorithms);
        }
        else if (type == 0x8003)
        {
            if (value.size() > 256)
                return false;
            fields["sctp_authenticated_chunk_types"] = Json(value);
        }
        else if (type == 0x8008)
            fields["sctp_auth_supported"] = std::ranges::contains(value, 15);
        const auto padded = (length + 3) & ~size_t{3};
        if (length != bytes.size() && padded > bytes.size())
            return false;
        bytes = bytes.subspan(std::min(padded, bytes.size()));
    }
    return true;
}

void Engine::inspectSctp(const TransportPacket& packet, int64_t timestampUs)
{
    // Walk complete chunks and reject the entire packet if any declared length crosses its boundary.
    const auto bytes = packet.payload;
    if (bytes.size() < 16 || !packet.source.port || !packet.destination.port)
        return;
    const uint32_t tag = be32(bytes, 4);
    TransportKey key{{packet.source, packet.destination}, Protocol::Sctp, tag};
    Json fields;
    auto chunks = bytes.subspan(12);
    for (unsigned count = 0; !chunks.empty(); ++count)
    {
        if (count >= 256 || chunks.size() < 4)
            return;
        const auto type = chunks[0], flags = chunks[1];
        const size_t length = be16(chunks, 2), padded = (length + 3) & ~size_t{3};
        if (length < 4 || padded > chunks.size() || (!tag && type != 1))
            return;
        const auto chunk = chunks.first(length);
        chunks = chunks.subspan(padded);
        if (type == 1 || type == 2)
        {
            if (count || !chunks.empty() || flags || length < 20 || (type == 1) != (tag == 0) ||
                !be32(chunk, 4) || !be16(chunk, 12) || !be16(chunk, 14) ||
                !sctpParameters(chunk.subspan(20), fields))
                return;
            key.domain = be32(chunk, 4);
            fields["sctp_setup"] = type == 1 ? "INIT" : "INIT ACK";
            fields["sctp_initiate_tag"] = hex32(key.domain);
            fields["sctp_outbound_streams"] = be16(chunk, 12);
            fields["sctp_inbound_streams"] = be16(chunk, 14);
        }
        else if (type == 10 || type == 11)
        {
            if (flags || (type == 10 ? length <= 4 : length != 4))
                return;
            fields[type == 10 ? "sctp_cookie_echo" : "sctp_cookie_ack"] = true;
        }
        else if (type == 15)
        {
            if (flags || length <= 8 || fields.contains("sctp_auth_hmac"))
                return;
            const auto algorithm = be16(chunk, 6);
            if ((algorithm == 1 && length != 28) || (algorithm == 3 && length != 40))
                return;
            fields["sctp_auth_hmac"] = sctpHmac(algorithm);
            fields["sctp_auth_key_id"] = be16(chunk, 4);
        }
        else if (type == 0 || type == 64)
        {
            // RFC 6083 maps each DTLS record to one SCTP user message. Skip fragmented DATA and I-DATA.
            const size_t header = type == 0 ? 16 : 20;
            if (length <= header)
                return;
            const auto payload = chunk.subspan(header);
            if ((flags & 3) == 3 && DtlsStream::recognizes(payload) && payload[0] == TlsRecordHandshake &&
                be16(payload, 11) + DtlsRecordHeaderBytes == payload.size())
            {
                DtlsStream dtls;
                if (!dtls.feed(payload, [&](const Hello& hello) { recordTransportHello(fields, "sctp_", hello); }))
                    return;
            }
        }
    }
    if (fields.empty() && !transports_.contains(key))
        return;
    if (tag && !fields.empty())
        fields["sctp_verification_tag"] = hex32(tag);
    noteTransport(key, timestampUs, std::move(fields), packet.loopback);
}
}
