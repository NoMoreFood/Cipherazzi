#include "Engine.h"
#include <algorithm>
#include <bit>

namespace Cipherazzi
{
void Engine::inspectIpsec(const TransportPacket& packet, int64_t timestampUs)
{
    if (timestampUs >= nextExpiry_)
        expire(timestampUs);
    auto headers = packet;
    if (packet.protocol != IpProtocolUdp || packet.ipsecProtocol == IpProtocolAh)
        headers.source.port = headers.destination.port = 0;
    const auto retained = memory() - ipsec_.memory(), count = flowCount() - ipsec_.count();
    ipsec_.feed(headers, timestampUs, nextId_, limits_.bytes > retained ? limits_.bytes - retained : 0,
        limits_.flows > count ? limits_.flows - count : 0, protocolSink());
    publishUsage();
}

bool Engine::inspectDtls(const TransportPacket& packet, int64_t timestampUs)
{
    // Track bounded DTLS handshakes across datagrams and publish newly visible evidence.
    const auto key = FlowKey::make(packet.source, packet.destination);
    auto found = dtls_.empty() ? dtls_.end() : dtls_.find(key);
    if (found == dtls_.end())
    {
        if (!DtlsStream::recognizes(packet.payload))
            return false;
        if (!admitFlow(16384))
            return true;
        found = dtls_.try_emplace(key).first;
        auto& flow = found->second;
        flow.streams = std::make_unique<std::array<DtlsStream, 2>>();
        auto& observation = flow.observation;
        observation.flowId = ++nextId_;
        observation.firstUs = timestampUs;
        observation.source = packet.source;
        observation.destination = packet.destination;
        observation.udp = true;
        observation.dtlsVersion = be16(packet.payload, 1);
        dtlsBytes_ += flow.memory();
    }
    auto& flow = found->second;
    auto& observation = flow.observation;
    observation.loopback |= packet.loopback;
    flow.lastUs = observation.lastUs = std::max(flow.lastUs, timestampUs);
    if (!flow.streams)
        return true;
    const auto retained = flow.memory();
    const auto direction = packet.source == key.a ? 0 : 1;
    bool updated = false, invalid = false;
    const bool valid = (*flow.streams)[direction].feed(packet.payload, [&](Hello& hello)
    {
        if (isTlsHello(hello.type))
        {
            const auto source = hello.client ? packet.source : packet.destination;
            if ((observation.clientHello || observation.serverHello) && observation.source != source)
            {
                invalid = true;
                return;
            }
            observation.source = source;
            observation.destination = hello.client ? packet.destination : packet.source;
            applyHello(observation, std::move(hello), timestampUs);
        }
        else if (hello.type == DtlsHelloVerifyRequest)
        {
            // HelloVerifyRequest is a server cookie challenge, distinct from a TLS HelloRetryRequest.
            if ((observation.clientHello || observation.serverHello) && packet.source != observation.destination)
            {
                invalid = true;
                return;
            }
            observation.source = packet.destination;
            observation.destination = packet.source;
            observation.dtlsCookie = true;
            observation.crypto.retryUs = timestampUs;
        }
        else
            invalid |= !applyHandshake(observation, hello, packet.source == observation.source,
                observation.serverHello && observation.version < Tls13Version, timestampUs);
        updated = true;
    });
    const bool overBudget = memory() - retained + flow.memory() > limits_.bytes;
    if (!valid || invalid || overBudget)
    {
        const bool limited = (*flow.streams)[direction].limited() || overBudget;
        if (limited)
            ++counters_.reassemblyLimit;
        else
            ++counters_.malformed;
        observation.detail = limited ? "DTLS inspection limit reached" : "Malformed DTLS handshake";
    }
    flow.observed |= observation.clientHello || observation.serverHello || observation.retrySeen ||
        observation.dtlsCookie;
    if (updated || !valid || invalid || overBudget)
        emit(observation);
    if (!valid || invalid || overBudget || (observation.serverHello && observation.version == Tls13Version) ||
        ((*flow.streams)[0].finished() && (*flow.streams)[1].finished()))
    {
        flow.streams.reset();
    }
    dtlsBytes_ = dtlsBytes_ - retained + flow.memory();
    return true;
}

void Engine::indexQuic(QuicFlow& flow, bool remove)
{
    // Keep visible connection IDs indexed for path changes and remove stale associations.
    if (remove)
    {
        for (const auto& id : flow.indexedIds)
        {
            const auto found = quicIds_.find(id.first);
            if (found == quicIds_.end())
                continue;
            std::erase_if(found->second.owners,
                [&](const CidOwner& owner) { return owner.flow == &flow && owner.client == id.second; });
            if (!--found->second.references)
                quicIds_.erase(found);
        }
        return;
    }
    const auto before = flow.memory();
    const auto& o = flow.observation;
    auto add = [&](std::string raw, bool client)
    {
        if (raw.empty() || std::ranges::any_of(flow.indexedIds,
            [&](const auto& id) { return id.first == raw && id.second == client; }))
            return;
        cidLengths_.set(raw.size());
        auto& entry = quicIds_[raw];
        ++entry.references;
        if (entry.owners.size() < 16)
            entry.owners.push_back({&flow, client});
        flow.indexedIds.emplace_back(std::move(raw), client);
    };
    for (const auto [id, client] : {std::pair{&o.quicOriginalId, true}, {&o.quicClientId, false},
        {&o.quicServerId, true}, {&o.quicRetryId, true}})
    {
        std::vector<uint8_t> decoded;
        if (!unhex(*id, decoded))
            continue;
        add(std::string(decoded.begin(), decoded.end()), client);
    }
    if (flow.http)
        for (const auto& [id, client] : flow.http->ids())
            add(id, client);
    quicBytes_ = quicBytes_ - before + flow.memory();
}

Engine::QuicFlow* Engine::findQuic(Bytes cid, bool& client) const
{
    if (cid.empty())
        return nullptr;
    const auto found = quicIds_.find(std::string_view(reinterpret_cast<const char*>(cid.data()), cid.size()));
    if (found == quicIds_.end() || found->second.references != 1 || found->second.owners.size() != 1)
        return nullptr;
    client = found->second.owners.front().client;
    return found->second.owners.front().flow;
}

void Engine::quicPath(QuicFlow& flow, const TransportPacket& packet, bool client, int64_t timestampUs)
{
    auto& o = flow.observation;
    o.loopback |= packet.loopback;
    const auto source = client ? packet.source : packet.destination;
    const auto destination = client ? packet.destination : packet.source;
    auto found = std::ranges::find_if(o.quicPaths,
        [&](const Observation::QuicPath& path) { return path.source == source && path.destination == destination; });
    flow.lastUs = o.lastUs = std::max(flow.lastUs, timestampUs);
    if (found != o.quicPaths.end())
    {
        // Existing paths change only counters; avoid walking retained handshake metadata per packet.
        found->lastUs = std::max(found->lastUs, timestampUs);
        ++found->packets;
        return;
    }
    const auto before = flow.memory();
    if (o.quicPaths.size() < 16 &&
        memory() + 4096 <= limits_.bytes)
    {
        o.quicPaths.push_back({source, destination, timestampUs, timestampUs, 1});
    }
    else
    {
        if (o.quicPathsDropped < UINT32_MAX)
            ++o.quicPathsDropped;
    }
    if (flow.observed)
        emit(o);
    quicBytes_ = quicBytes_ - before + flow.memory();
}

void Engine::updateHttp3(QuicFlow& flow, size_t previousBytes)
{
    quicBytes_ = quicBytes_ - previousBytes + flow.memory();
    indexQuic(flow);

    // Authenticated EncryptedExtensions can become available after a delayed key log flush.
    auto& crypto = flow.observation.crypto;
    if (crypto.earlyDataOffered == 1 && !crypto.earlyDataAccepted.has_value())
    {
        if (const auto accepted = flow.http->earlyDataAccepted())
        {
            crypto.earlyDataAccepted = accepted;
            emit(flow.observation);
        }
    }
}

bool Engine::observeQuic(const TransportPacket& packet, int64_t timestampUs)
{
    const auto bytes = packet.payload;
    if (quic_.empty() || bytes.empty())
        return false;
    bool client = false;
    size_t cidLength = 0;
    uint32_t emptyCidVersion = 0;
    QuicFlow* flow = nullptr;
    if (bytes[0] & 0x80)
    {
        const auto header = quicHeader(bytes);
        if (!header || header->initial() || header->retry())
            return false;
        flow = findQuic(header->destinationId, client);
        cidLength = header->destinationId.size();
        if (!cidLength)
            emptyCidVersion = header->version;
        if (flow && flow->observation.quicVersion != header->version)
            flow = nullptr;
    }
    else
    {
        // Short headers omit CID length. Refuse collisions and ambiguous prefix matches.
        for (auto lengths = cidLengths_.to_ulong(); lengths; lengths &= lengths - 1)
        {
            const size_t length = std::countr_zero(lengths);
            if (length + 17 > bytes.size())
                break;
            const auto indexed = quicIds_.find(std::string_view(
                reinterpret_cast<const char*>(bytes.data() + 1), length));
            if (indexed == quicIds_.end())
                continue;
            const auto& entry = indexed->second;
            if (entry.references != 1)
                return false;
            if (entry.owners.size() != 1)
                continue;
            if (flow)
                return false;
            flow = entry.owners.front().flow;
            client = entry.owners.front().client;
            cidLength = length;
        }
    }
    if (!flow && ((bytes[0] & 0xc0) == 0x40 || emptyCidVersion))
    {
        const auto found = quic_.find(FlowKey::make(packet.source, packet.destination));
        if (found != quic_.end() && found->second.size() == 1)
        {
            auto* candidate = found->second.front().get();
            const auto& o = candidate->observation;
            client = packet.source == o.source;
            if ((!emptyCidVersion || emptyCidVersion == o.quicVersion) &&
                (client ? candidate->serverInitialSeen && o.quicServerId.empty() : o.quicClientId.empty()))
                flow = candidate;
            else if (!emptyCidVersion && candidate->http && candidate->http->active())
            {
                // A delayed key log can hide newly issued IDs; packet authentication still gates decoding.
                flow = candidate;
                cidLength = (client ? o.quicServerId : o.quicClientId).size() / 2;
            }
        }
    }
    if (!flow)
        return false;
    if (flow->http && flow->http->active())
    {
        const auto before = flow->memory();
        const auto used = memory() - flow->http->memory();
        flow->http->feed(bytes, client, cidLength, timestampUs,
            limits_.bytes - std::min(used, limits_.bytes));
        updateHttp3(*flow, before);
    }
    quicPath(*flow, packet, client, timestampUs);
    return true;
}
}
