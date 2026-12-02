#include "Engine.h"
#include "TestSupport.h"
#include "Telemetry.h"

#include <algorithm>
#include <fstream>
#include <map>
#include <stdexcept>
#include <windows.h>
#include <wincrypt.h>

namespace Cipherazzi::Tests
{
void protocolOwnershipCoverage()
{
    // Interleaved connections keep their request pairing and upgrades through fragmentation and tuple reuse.
    for (const size_t segment : {size_t{1}, size_t{7}, SIZE_MAX})
    {
        Counters counters;
        std::map<uint64_t, Observation> observed;
        Engine engine(counters, [&](Observation row)
        {
            if (!row.lifecycleOnly)
                observed[row.flowId] = std::move(row);
        });
        uint32_t sequences[2][2]{{100, 900}, {100, 900}};
        int64_t timestamp = 1;
        auto bytes = [](std::string_view text)
        {
            return Bytes(reinterpret_cast<const uint8_t*>(text.data()), text.size());
        };
        auto send = [&](int flow, bool server, Bytes payload, uint8_t flags = 0x18)
        {
            TransportPacket packet;
            packet.source.address[0] = packet.destination.address[0] = 10;
            packet.source.address[3] = server ? 2 : 1;
            packet.destination.address[3] = server ? 1 : 2;
            packet.source.port = server ? 8080 : static_cast<uint16_t>(40000 + flow);
            packet.destination.port = server ? static_cast<uint16_t>(40000 + flow) : 8080;
            packet.flags = flags;
            size_t offset = 0;
            do
            {
                const auto size = std::min(segment, payload.size() - offset);
                packet.sequence = sequences[flow][server];
                packet.payload = payload.subspan(offset, size);
                engine.tcp(packet, timestamp++);
                sequences[flow][server] += static_cast<uint32_t>(size) + ((flags & 3) != 0);
                offset += size;
            } while (offset < payload.size());
        };
        auto connect = [&](int flow)
        {
            send(flow, false, {}, 2);
            send(flow, true, {}, 0x12);
        };
        connect(0);
        connect(1);
        send(0, false, bytes("CONNECT target.test:443 HTTP/1.1\r\n\r\n"));
        send(1, false, bytes("HEAD / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n"));
        send(1, true, bytes("HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"
            "HTTP/1.1 204 No Content\r\n\r\n"));
        const std::string_view response = "HTTP/1.1 200 Connection Established\r\n\r\n";
        std::vector<uint8_t> tunnel(response.begin(), response.end());
        const auto serverHello = record(hello(false, 0x0304, false, false, {}), 22);
        tunnel.insert(tunnel.end(), serverHello.begin(), serverHello.end());
        send(0, true, tunnel);
        send(0, false, record(hello(true, 0x0304, false, false, {}), 22));
        require(observed.at(1).clientHello && observed.at(1).serverHello &&
            observed.at(1).application->fields.value("http_tunnel_established", false) &&
            observed.at(2).protocol == Observation::Protocol::Http && !observed.at(2).serverHello &&
            observed.at(2).application->fields["http_status_codes"].size() == 2,
            "Interleaved HTTP pairing or a tunnel transition leaked between connections");

        // One connection's terminal upgrade must not finish another connection or survive socket reuse.
        send(1, false, bytes("GET /ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"));
        send(1, true, bytes("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
            "Upgrade: websocket\r\n\r\n"));
        send(1, false, bytes("\x81\x82xxxxxx"));
        connect(0);
        send(0, false, bytes("GET /fresh HTTP/1.1\r\nHost: fresh.test\r\n\r\n"));
        send(0, true, bytes("HTTP/1.1 204 No Content\r\n\r\n"));
        require(observed.at(3).protocol == Observation::Protocol::Http && !observed.at(3).serverHello &&
            !observed.at(3).application->fields.contains("http_tunnel_established") &&
            observed.at(3).application->fields["http_host"] == "fresh.test",
            "Reused sockets inherited an old connection's protocol state");
        engine.expire(timestamp, true);
        require(!counters.malformed && !counters.reassemblyLimit && !counters.activeFlows && !counters.bufferedBytes,
            "Protocol retirement leaked parser memory or reported a false failure");
    }
}

void tcpReassemblyCoverage()
{
    using Buffer = std::vector<uint8_t>;
    const Buffer small(3, 'a');

    // A full sparse window accepts duplicate, contained, and extended retransmissions across sequence wrap.
    for (const auto start : {1000U, 0xfffffff0U})
    {
        TcpStream stream;
        stream.begin(start);
        Buffer delivered;
        auto sink = [&](Bytes bytes)
        {
            delivered.insert(delivered.end(), bytes.begin(), bytes.end());
            return true;
        };
        for (uint32_t index = 0; index < 64; ++index)
            require(stream.feed(start + 2 + index * 4, Bytes(small).first(2), sink),
                "The sparse TCP window rejected an admitted segment");
        const auto memory = stream.memory();
        require(stream.feed(start + 2, Bytes(small).first(2), sink) &&
            stream.feed(start + 3, Bytes(small).first(1), sink) && stream.memory() == memory &&
            stream.feed(start + 2, small, sink) && !stream.limited(),
            "A TCP retransmission consumed a new slot or hit the existing window limit");
        const Buffer complete(258, 'a');
        require(stream.feed(start, complete, sink) && delivered == complete,
            "Overlapping retransmissions lost or duplicated delivered TCP bytes");
    }
    TcpStream large;
    large.begin(0);
    auto discard = [](Bytes) { return true; };
    require(large.feed(1, Buffer(400000, 'a'), discard) &&
        large.feed(1, Buffer(400000, 'a'), discard) && large.feed(1, Buffer(410000, 'a'), discard) &&
        !large.limited() && large.memory() <= 524288,
        "TCP retransmissions were charged for existing bytes or exceeded the memory limit");
    require(!large.feed(1, Buffer(524288, 'a'), discard) && large.limited(),
        "An extended TCP retransmission bypassed the memory limit");
    TcpStream full;
    full.begin(0);
    for (uint32_t index = 1; index <= 64; ++index)
        require(full.feed(index * 4, small, discard), "The sparse TCP fixture did not fill its window");
    require(!full.feed(260, small, discard) && full.limited(), "A new TCP segment bypassed the window limit");

    // Reject conflicting equal, shorter, longer, partial, and gap-filling segments before delivering any bytes.
    for (const auto start : {1000U, 0xfffffff0U})
        for (const auto [offset, size] : {std::pair{4U, 4U}, {4U, 2U}, {4U, 6U},
            {2U, 4U}, {6U, 4U}, {0U, 10U}})
        {
            TcpStream stream;
            stream.begin(start);
            size_t delivered = 0;
            auto sink = [&](Bytes bytes) { delivered += bytes.size(); return true; };
            require(stream.feed(start + 4, Buffer(4, 'a'), sink), "The TCP conflict fixture was rejected");
            require(!stream.feed(start + offset, Buffer(size, 'b'), sink) && stream.malformed() &&
                !stream.limited() && delivered == 0 && !stream.feed(start, Buffer(12, 'a'), sink),
                "Contradictory TCP bytes reached a parser or resumed after rejection");
        }

    // The engine must record malformed evidence instead of a substituted ServerHello cipher.
    Counters counters;
    std::vector<Observation> output;
    Engine engine(counters, [&](Observation row) { output.push_back(std::move(row)); });
    const auto client = record(hello(true, 0x0304, false, false, {}), 22);
    const auto server = record(hello(false, 0x0304, false, false, {}), 22);
    auto changed = server;
    changed[45] = 2;
    changed.push_back(0);
    engine.tcp(packet({}, 1000, true, 2), 1);
    engine.tcp(packet({}, 3000, false, 0x12), 2);
    engine.tcp(packet(client, 1001, true, 0x18), 3);
    engine.tcp(packet(Bytes(server).subspan(1), 3002, false, 0x18), 4);
    engine.tcp(packet(Bytes(changed).subspan(1), 3002, false, 0x18), 5);
    engine.tcp(packet(Bytes(server).first(1), 3001, false, 0x18), 6);
    require(counters.malformed == 1 && counters.reassemblyLimit == 0 && !output.empty() &&
        output.back().detail == "Malformed handshake" &&
        std::ranges::none_of(output, [](const Observation& row) { return row.serverHello || row.cipher != 0; }),
        "Conflicting TCP retransmissions produced a substituted cipher or an incorrect resource-limit report");
    engine.expire(10, true);
    require(counters.bufferedBytes == 0, "A rejected TCP stream retained its buffered payload");
}

void protocolCoverage()
{
    tcpReassemblyCoverage();
    using Buffer = std::vector<uint8_t>;
    auto packet = [](Bytes bytes, uint32_t sequence, bool client, uint8_t flags = 0x18)
    {
        TransportPacket value;
        value.source.address[0] = value.destination.address[0] = 10;
        value.source.address[3] = client ? 1 : 2;
        value.destination.address[3] = client ? 2 : 1;
        value.source.port = client ? 42000 : 2222;
        value.destination.port = client ? 2222 : 42000;
        value.sequence = sequence;
        value.flags = flags;
        value.payload = bytes;
        return value;
    };
    auto framed = [](Buffer body)
    {
        size_t padding = 8 - (body.size() + 5) % 8;
        if (padding < 4)
            padding += 8;
        const auto length = static_cast<uint32_t>(body.size() + padding + 1);
        Buffer result{static_cast<uint8_t>(length >> 24), static_cast<uint8_t>(length >> 16),
            static_cast<uint8_t>(length >> 8), static_cast<uint8_t>(length), static_cast<uint8_t>(padding)};
        result.insert(result.end(), body.begin(), body.end());
        result.resize(result.size() + padding, 0x42);
        return result;
    };
    auto kex = [&](bool client, std::string cipher = "", std::string hostAlgorithm = "ssh-ed25519",
        bool guess = false, std::string exchange = "curve25519-sha256,ecdh-sha2-nistp256")
    {
        Buffer body(17, 0x42);
        body[0] = 20;
        const std::array<std::string, 10> names{exchange, hostAlgorithm,
            cipher.empty() ? client ? "aes128-ctr,aes256-ctr" : "aes256-ctr,aes128-ctr" : cipher,
            cipher.empty() ? client ? "aes128-ctr,aes256-ctr" : "aes256-ctr,aes128-ctr" : cipher,
            "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""};
        for (const auto& value : names)
        {
            const auto length = static_cast<uint32_t>(value.size());
            body.insert(body.end(), {static_cast<uint8_t>(length >> 24), static_cast<uint8_t>(length >> 16),
                static_cast<uint8_t>(length >> 8), static_cast<uint8_t>(length)});
            body.insert(body.end(), value.begin(), value.end());
        }
        body.resize(body.size() + 5, 0);
        body[body.size() - 5] = guess ? 1 : 0;
        return framed(std::move(body));
    };
    const std::string banner = "SSH-2.0-TestEndpoint\r\n";
    auto sshString = [](Buffer& target, Bytes value)
    {
        const auto size = static_cast<uint32_t>(value.size());
        target.insert(target.end(), {static_cast<uint8_t>(size >> 24), static_cast<uint8_t>(size >> 16),
            static_cast<uint8_t>(size >> 8), static_cast<uint8_t>(size)});
        target.insert(target.end(), value.begin(), value.end());
    };
    const std::string hostType = "ssh-ed25519";
    const Bytes hostName(reinterpret_cast<const uint8_t*>(hostType.data()), hostType.size());
    Buffer hostKey;
    sshString(hostKey, hostName);
    sshString(hostKey, Buffer(32, 0x42));
    Buffer signature;
    sshString(signature, hostName);
    sshString(signature, Buffer(64, 0x24));
    Buffer reply{31};
    sshString(reply, hostKey);
    sshString(reply, Buffer(32, 0x18));
    sshString(reply, signature);
    const auto hostReply = framed(reply);
    auto transcript = [&](bool client)
    {
        Buffer bytes(banner.begin(), banner.end());
        const auto offers = kex(client);
        bytes.insert(bytes.end(), offers.begin(), offers.end());
        if (!client)
            bytes.insert(bytes.end(), hostReply.begin(), hostReply.end());
        const auto newKeys = framed({21});
        bytes.insert(bytes.end(), newKeys.begin(), newKeys.end());
        bytes.insert(bytes.end(), 64, 0xff);
        return bytes;
    };
    Counters counters;
    std::vector<Observation> observations;
    Engine engine(counters, [&](Observation observation)
    {
        if (!observation.lifecycleOnly)
            observations.push_back(std::move(observation));
    });

    // Split banners and packets, reorder segments, and replay overlap before both directions activate keys.
    engine.tcp(packet({}, 1000, true, 2), 1);
    engine.tcp(packet({}, 9000, false, 0x12), 2);
    const auto client = transcript(true), server = transcript(false);
    engine.tcp(packet(Bytes(client).subspan(17), 1018, true), 3);
    engine.tcp(packet(Bytes(client).first(17), 1001, true), 4);
    engine.tcp(packet(client, 1001, true), 5);
    for (size_t offset = 0; offset < server.size(); ++offset)
        engine.tcp(packet(Bytes(server).subspan(offset, 1), static_cast<uint32_t>(9001 + offset), false),
            6 + static_cast<int64_t>(offset));
    engine.expire(1000000, true);
    require(!observations.empty() && observations.back().state == "ssh_newkeys_observed" &&
        observations.back().ssh->selected[2] == "aes128-ctr" && counters.malformed == 0 &&
        counters.bufferedBytes == 0, "SSH selection, reassembly, or encrypted-data boundary failed");
    require(!observations.front().ssh->peers[1].kexInit,
        "A queued SSH observation changed after its later negotiation was received");
    CryptoCatalog catalog;
    const auto summary = catalog.summarize(observations.back(), [](const auto&, const auto&, Bytes) {});
    require(summary.encryption == "AES_128" && summary.keyBits == 128 &&
        summary.exchange == "curve25519-sha256", "SSH selections were not summarized independently of TLS");
    const auto sshEvidence = Json::parse(summary.json);
    require(sshEvidence.value("ssh_host_key_sha256", "") == sha256(hostKey) &&
        sshEvidence.value("ssh_host_key_type", "") == "ssh-ed25519" &&
        sshEvidence.value("ssh_host_key_bits", 0) == 256 &&
        sshEvidence.value("ssh_exchange_signature", "") == "ssh-ed25519" &&
        sshEvidence.value("ssh_host_key_trust", "") == "Not verified",
        "Visible SSH host key evidence was missing or implied trust");

    // A server's guessed first packet can precede the client's KEXINIT. Keep it only if both guesses match.
    for (const bool correct : {true, false})
    {
        SshStream serverStream, clientStream;
        Observation guessed;
        auto accept = [&](int peer, const SshMessage& message)
        {
            applySsh(guessed, peer, message);
            guessed.ssh->rolesKnown = true;
        };
        auto serverGuess = kex(false, "", "ssh-ed25519", true,
            correct ? "curve25519-sha256,ecdh-sha2-nistp256" :
                "ecdh-sha2-nistp256,curve25519-sha256");
        Buffer early(banner.begin(), banner.end());
        early.insert(early.end(), serverGuess.begin(), serverGuess.end());
        early.insert(early.end(), hostReply.begin(), hostReply.end());
        require(serverStream.feed(early, [&](const SshMessage& message) { accept(1, message); }) &&
            clientStream.feed(Buffer(banner.begin(), banner.end()),
                [&](const SshMessage& message) { accept(0, message); }) &&
            clientStream.feed(kex(true), [&](const SshMessage& message) { accept(0, message); }) &&
            guessed.ssh->peers[1].firstKexPacketFollows &&
            (guessed.ssh->hostKeySha256 == sha256(hostKey)) == correct,
            "An SSH speculative key reply was accepted or discarded against the wrong selected algorithms");
        if (!correct)
            require(serverStream.feed(hostReply, [&](const SshMessage& message) { accept(1, message); }) &&
                guessed.ssh->hostKeySha256 == sha256(hostKey),
                "A real SSH key reply after an incorrect guess was skipped");
    }

    // OpenSSH-generated certificates retain the certified key fingerprint across certificate serialization.
    std::ifstream certificateInput(std::filesystem::path(CIPHERAZZI_FIXTURE_DIRECTORY) / "ssh-certificates.json");
    const auto certificateFixtures = Json::parse(certificateInput);
    auto decode = [](const std::string& encoded)
    {
        DWORD size = 0;
        require(CryptStringToBinaryA(encoded.c_str(), static_cast<DWORD>(encoded.size()), CRYPT_STRING_BASE64,
            nullptr, &size, nullptr, nullptr) != FALSE, "SSH certificate fixture encoding is invalid");
        Buffer result(size);
        require(CryptStringToBinaryA(encoded.c_str(), static_cast<DWORD>(encoded.size()), CRYPT_STRING_BASE64,
            result.data(), &size, nullptr, nullptr) != FALSE, "SSH certificate fixture could not decode");
        result.resize(size);
        return result;
    };
    for (const auto& certificateFixture : certificateFixtures)
    {
        const auto certificate = decode(certificateFixture["certificate"].string());
        const auto publicKey = decode(certificateFixture["public_key"].string());
        const std::string negotiated = certificateFixture["negotiated"].string(),
            signatureName = certificateFixture["signature"].string();
        auto inspectKey = [&](Bytes key, const std::string& signatureType, bool fragmented)
        {
            Observation result;
            result.ssh = std::make_shared<Observation::Ssh>();
            result.ssh->rolesKnown = true;
            SshStream clientParser, serverParser;
            Buffer clientOffer(banner.begin(), banner.end()), serverOffer = clientOffer;
            const auto algorithms = kex(true, "", negotiated);
            clientOffer.insert(clientOffer.end(), algorithms.begin(), algorithms.end());
            serverOffer.insert(serverOffer.end(), algorithms.begin(), algorithms.end());
            require(clientParser.feed(clientOffer, [&](const SshMessage& message) { applySsh(result, 0, message); }) &&
                serverParser.feed(serverOffer, [&](const SshMessage& message) { applySsh(result, 1, message); }),
                "SSH certificate algorithm offers were rejected");
            Buffer signedExchange;
            sshString(signedExchange, Bytes(reinterpret_cast<const uint8_t*>(signatureType.data()),
                signatureType.size()));
            sshString(signedExchange, Buffer(64, 0x24));
            Buffer exchange{31};
            sshString(exchange, key);
            sshString(exchange, Buffer(32, 0x18));
            sshString(exchange, signedExchange);
            const auto frame = framed(exchange);
            for (size_t offset = 0; offset < frame.size();)
            {
                const auto count = fragmented ? size_t{1} : frame.size();
                require(serverParser.feed(Bytes(frame).subspan(offset, count),
                    [&](const SshMessage& message) { applySsh(result, 1, message); }),
                    "A fragmented SSH certificate reply was rejected");
                offset += count;
            }
            return result;
        };
        const auto certified = inspectKey(certificate, signatureName, true);
        const auto evidence = Json::parse(catalog.summarize(certified,
            [](const auto&, const auto&, Bytes) {}).json);
        require(certified.ssh->hostKeyType == certificateFixture["key_type"].get<std::string>() &&
            certified.ssh->hostKeyBits == certificateFixture["bits"].get<int>() &&
            certified.ssh->hostKeySha256 == certificateFixture["key_sha256"].get<std::string>() &&
            certified.ssh->hostKeySha256 == sha256(publicKey) && evidence.contains("ssh_host_certificate"),
            "An OpenSSH certificate lost its certified key, size, or OpenSSH fingerprint");
        const auto& details = evidence["ssh_host_certificate"];
        require(details["serial"] == 42 && details["type"] == "Host" &&
            details["key_id"] == "cipherazzi-test-host" && details["principals"] ==
            Json::array({"service.example.test", "alias.example.test"}) &&
            details["valid_after"] == 1577836800ULL && details["valid_before"] == 1893456000ULL &&
            details["authority_key_type"] == "ssh-ed25519" && details["signature_algorithm"] == "ssh-ed25519" &&
            details["sha256"] == sha256(certificate) && details["trust"] == "Not verified",
            "SSH certificate identity or CA evidence was lost or implied trust");
        require(inspectKey(certificate, negotiated, false).ssh->hostKeySha256.empty(),
            "A certificate algorithm name was accepted as an exchange signature algorithm");
        for (size_t length = 0; length < certificate.size(); ++length)
            require(inspectKey(Bytes(certificate).first(length), signatureName, false).ssh->hostKeySha256.empty(),
                "A truncated SSH certificate established host-key evidence");
    }

    // Client-only fixtures preserve offers without asserting a selected cipher or completed exchange.
    SshStream partial;
    Observation offered;
    const auto fixture = transcript(true);
    partial.feed(fixture, [&](const SshMessage& message) { applySsh(offered, 0, message); });
    require(offered.ssh->peers[0].kexInit && offered.ssh->selected[0].empty(),
        "One-sided SSH offers were reported as a negotiation");
    SshStream malformed;
    bool accepted = malformed.feed(Bytes(reinterpret_cast<const uint8_t*>(banner.data()), banner.size()),
        [](const SshMessage&) {});
    accepted &= malformed.feed(Buffer{0xff, 0xff, 0xff, 0xff, 8}, [](const SshMessage&) {});
    require(!accepted, "An oversized SSH packet length was accepted");

    // A midstream capture can retain both offers without establishing which peer was the client.
    Counters midstreamHealth;
    std::vector<Observation> midstream;
    Engine midstreamEngine(midstreamHealth, [&](Observation observation)
    {
        if (!observation.lifecycleOnly)
            midstream.push_back(std::move(observation));
    });
    midstreamEngine.tcp(packet(client, 1001, true), 1);
    midstreamEngine.tcp(packet(server, 9001, false), 2);
    midstreamEngine.expire(1000000, true);
    require(!midstream.empty() && !midstream.back().ssh->rolesKnown &&
        midstream.back().ssh->selected[0].empty(), "Midstream SSH offers established an unsupported selection");
    require(midstream.back().ssh->hostKeySha256.empty(), "Unknown SSH roles established a server host key");

    // Unknown payload classification requires enough unique reassembled bytes and stays explicitly uncertain.
    Buffer binary(8192), plaintext(8192, 'A'), gzip(8192);
    for (size_t index = 0; index < binary.size(); ++index)
        binary[index] = gzip[index] = static_cast<uint8_t>(index);
    gzip[0] = 0x1f;
    gzip[1] = 0x8b;
    auto classify = [&](const Buffer& payload, bool enabled, bool retransmit = false)
    {
        Counters health;
        std::vector<Observation> output;
        Engine sample(health, [&](Observation observation)
        {
            if (!observation.lifecycleOnly)
                output.push_back(std::move(observation));
        }, {.raw = enabled});
        sample.tcp(packet({}, 1000, true, 2), 1);
        sample.tcp(packet(payload, 1001, true), 2);
        if (retransmit)
            for (int repeat = 0; repeat < 20; ++repeat)
                sample.tcp(packet(payload, 1001, true), repeat + 3);
        sample.expire(1000000, true);
        require(health.bufferedBytes == 0, "Unknown TCP sample memory was retained after expiration");
        return output;
    };
    require(classify(binary, false).empty() && classify(plaintext, true).empty() &&
        classify(gzip, true).empty() && classify(Buffer(binary.begin(), binary.begin() + 512), true, true).empty(),
        "Disabled, plaintext, compressed, or retransmitted short samples produced an encryption claim");
    const auto raw = classify(binary, true);
    require(raw.size() == 1 && raw[0].state == "possible_encryption" && raw[0].raw.sampleBytes == 8192 &&
        raw[0].version == 0 && raw[0].cipher == 0 &&
        catalog.summarize(raw[0], [](const auto&, const auto&, Bytes) {}).encryption.empty(),
        "Unknown traffic was assigned a cipher or omitted its bounded statistical evidence");

    // UDP uses the same sample bounds without being mistaken for a TLS or QUIC handshake.
    const auto udp = ipTransport(binary, false, true, true, 22222);
    Counters udpHealth;
    std::vector<Observation> datagrams;
    int64_t endedUs{};
    Engine datagram(udpHealth, [&](Observation observation)
    {
        if (observation.lifecycleOnly)
            endedUs = observation.endedUs;
        else
            datagrams.push_back(std::move(observation));
    }, {.raw = true});
    datagram.packet(udp, PacketKind::Ip, 1);
    datagram.packet(udp, PacketKind::Ip, DefaultFlowIdleUs);
    datagram.expire(DefaultFlowIdleUs + MicrosecondsPerSecond);
    require(udpHealth.activeFlows == 1 && !endedUs, "A full UDP sample stopped tracking activity");
    datagram.expire(DefaultFlowIdleUs + MicrosecondsPerSecond, true);
    require(datagrams.size() == 1 && datagrams[0].udp && datagrams[0].raw.sampleBytes == 8192 &&
        endedUs == DefaultFlowIdleUs && udpHealth.bufferedBytes == 0 && udpHealth.activeFlows == 0,
        "Unknown UDP sampling or expiration failed");

    // Completing the first direction must leave a partial reply eligible for classification at expiry.
    const auto next = 2 * DefaultFlowIdleUs;
    datagram.packet(ipTransport(plaintext, false, true, true, 22222), PacketKind::Ip, next);
    datagram.packet(ipTransport(Bytes(binary).first(4096), false, true, false, 22222), PacketKind::Ip, next + 1);
    datagram.expire(next + 2, true);
    require(datagrams.size() == 2 && datagrams.back().raw.direction == 1 &&
        datagrams.back().raw.sampleBytes == 4096 && !udpHealth.bufferedBytes,
        "A completed UDP sample suppressed partial evidence from the other direction");
    Counters limitedHealth;
    Engine limited(limitedHealth, [](Observation) {}, {.bytes = 1, .raw = true});
    limited.packet(udp, PacketKind::Ip, 1);
    require(limitedHealth.reassemblyLimit == 1 && limitedHealth.flowLimit == 0 &&
        limitedHealth.bufferedBytes == 0, "UDP samples escaped their memory budget or misreported the limit");

    // Raw endpoint evidence must match a captured socket and process instance without supplying private material.
    const auto base = std::filesystem::temp_directory_path() /
        ("cipherazzi-raw-report-" + std::to_string(GetCurrentProcessId()));
    const auto database = base.string() + ".db", reportPath = base.string() + ".json";
    std::filesystem::remove(database);
    const auto timestamp = nowUs();
    auto captured = raw[0];
    captured.firstUs = captured.lastUs = timestamp;
    Json report{{"schema", "cipherazzi.raw/1"}, {"provider", "Raw operation control"},
        {"pid", 4242}, {"process_started_us", timestamp - 1000000}, {"operation_started_us", timestamp},
        {"timestamp_us", timestamp + 1000}, {"role", "client"}, {"transport", "TCP"}, {"success", true},
        {"algorithm", "AES"}, {"mode", "GCM"}, {"key_bits", 256},
        {"local", {{"address", captured.source.text()}, {"port", captured.source.port}}},
        {"remote", {{"address", captured.destination.text()}, {"port", captured.destination.port}}}};
    Counters storageHealth;
    {
        Storage storage(database, storageHealth, "Raw endpoint controls", "Controlled process lifetime",
            [&](Observation& observation)
        {
            observation.sourceOwner.pid = 4242;
            observation.sourceOwner.startedUs = timestamp - 1000000;
        });
        storage.enqueue(captured);
        for (int control = 0; control < 4; ++control)
        {
            auto value = report;
            if (control == 1)
                value["pid"] = 4343;
            else if (control == 2)
                value["process_started_us"] = timestamp - 500000;
            else if (control == 3)
                value["role"] = "server";
            { std::ofstream output(reportPath); output << value; }
            require(Telemetry::importEndpoint(reportPath, storage) == 1, "A public raw report was not ingested");
        }
        report["key"] = "private-material-must-be-rejected";
        { std::ofstream output(reportPath); output << report; }
        bool rejected = false;
        try { Telemetry::importEndpoint(reportPath, storage); }
        catch (const std::exception&) { rejected = true; }
        require(rejected, "A raw encryption report accepted nonpublic key material");
        storage.finish();
        const auto reader = openDb(database, SQLITE_OPEN_READONLY);
        require(scalar(reader.get(), "SELECT count(*) FROM connections WHERE cipher_id IS NULL AND encryption='' AND "
            "json_extract(crypto_json,'$.endpoint_confirmations[0].algorithm')='AES' AND "
            "json_array_length(crypto_json,'$.endpoint_confirmations')=2 AND "
            "json_extract(crypto_json,'$.handshake_confirmation')='Endpoint reported encryption'") == 1 &&
            scalar(reader.get(), "SELECT count(*) FROM endpoint_events WHERE "
                "json_extract(detail_json,'$.correlation') LIKE 'Unmatched%'") == 2,
            "Raw endpoint evidence was inferred from packets or crossed process identities");
    }
    std::filesystem::remove(reportPath);
    std::filesystem::remove(database);
}
}
