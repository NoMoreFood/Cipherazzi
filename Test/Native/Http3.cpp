#include "NetworkFixtures.h"
#include "Http3.h"
#include <sstream>
#include <wincrypt.h>

namespace Cipherazzi::Tests
{
void http3Coverage()
{
    // A blocked field section resumes after split encoder instructions without reinterpreting its insert count.
    QpackDecoder decoder;
    require(decoder.configure(220), "QPACK capacity setup failed");
    std::optional<uint64_t> required;
    std::vector<QpackDecoder::Field> fields;
    const auto block = fromHex("03811011");
    require(decoder.decode(block, fields, required) == QpackDecoder::Result::Blocked,
        "QPACK did not wait for a referenced insertion");
    const auto instructions = fromHex(
        "3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468");
    for (const auto byte : instructions)
        require(decoder.feed(Bytes(&byte, 1)), "A split QPACK encoder instruction failed");
    require(decoder.decode(block, fields, required) == QpackDecoder::Result::Complete && fields.size() == 2 &&
        fields[0] == QpackDecoder::Field{":authority", "www.example.com"} &&
        fields[1] == QpackDecoder::Field{":path", "/sample/path"}, "QPACK post-base references did not resume");
    require(decoder.feed(fromHex("00")), "QPACK duplicate failed");
    required.reset();
    require(decoder.decode(fromHex("040080"), fields, required) == QpackDecoder::Result::Complete &&
        fields[0].second == "/sample/path", "QPACK relative reference selected the wrong insertion");
    for (const auto invalid : {"0f00", "000080", "00002fffffffffff", "0080", "00005184ffffffff"})
    {
        required.reset();
        require(decoder.decode(fromHex(invalid), fields, required) == QpackDecoder::Result::Invalid,
            "Malformed QPACK fields were accepted");
    }

    // Replay actual encrypted endpoint traffic, including CID rotation and key updates, through the live engine.
    auto fixtures = Json::array();
    for (const auto name : {"http3.json", "http3-resumption.json"})
    {
        std::ifstream input(std::filesystem::path(CIPHERAZZI_FIXTURE_DIRECTORY) / name);
        for (auto& fixture : Json::parse(input))
            fixtures.push_back(std::move(fixture));
    }
    for (const auto& fixture : fixtures)
    {
        std::vector<std::pair<bool, Buffer>> packets;
        for (const auto& item : fixture["packets"])
        {
            const auto& encoded = item[1].string();
            DWORD size = 0;
            require(CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()), CRYPT_STRING_BASE64,
                nullptr, &size, nullptr, nullptr), "Invalid HTTP/3 fixture encoding");
            Buffer bytes(size);
            require(CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()), CRYPT_STRING_BASE64,
                bytes.data(), &size, nullptr, nullptr), "HTTP/3 fixture could not be read");
            packets.emplace_back(item[0].get<bool>(), std::move(bytes));
        }
        for (const int scenario : {0, 1, 2, 3, 4, 5, 6})
        {
            if (fixture.contains("accepted") && scenario != 1)
                continue;
            KeyLog keys;
            auto import = [&]
            {
                std::istringstream lines(fixture["secrets"].string());
                for (std::string line; std::getline(lines, line);)
                    keys.ingest(line);
            };
            if (scenario != 1 && scenario != 5)
                import();
            HttpSpy spy({.bodyBytes=1024, .queueBytes=scenario == 5 ? size_t{4096} : 2 * 1024 * 1024,
                .secretWaitUs=5000000}, keys);
            std::map<std::pair<uint64_t, uint32_t>, HttpExchange> exchanges;
            spy.sink([&](HttpExchange exchange)
            {
                exchanges[{exchange.flowId, exchange.sequence}] = std::move(exchange);
            });
            Counters counters;
            std::optional<bool> earlyAcceptance;
            Engine engine(counters, [&](Observation row)
            {
                if (!row.lifecycleOnly)
                    earlyAcceptance = row.crypto.earlyDataAccepted;
            });
            engine.httpSpy(&spy);
            int64_t timestamp = 1700000000000000;
            std::vector<size_t> order(packets.size());
            for (size_t i = 0; i < order.size(); ++i)
                order[i] = i;
            if (scenario == 2)
                for (size_t i = fixture["application_start"].get<size_t>(); i + 3 < order.size() - 2; i += 4)
                    std::reverse(order.begin() + i, order.begin() + i + 4);
            size_t large = 0;
            bool padded = false;
            for (const auto index : order)
            {
                auto [client, bytes] = packets[index];
                if (scenario == 4 && index > fixture["application_start"].get<size_t>() && client &&
                    bytes.size() > 1000 && ++large == 2)
                    continue;
                if (scenario == 3 && !(bytes[0] & 128))
                    bytes.back() ^= 1;
                if (scenario == 6)
                    if (const auto header = quicHeader(bytes); header && !header->initial() && !header->retry() &&
                        header->packet.size() == bytes.size())
                    {
                        bytes.resize(bytes.size() + 128);
                        padded = true;
                    }
                const auto wire = ipTransport(bytes, false, true, client);
                engine.packet(wire, PacketKind::Ip, timestamp += 1000);
                if (scenario == 2)
                    engine.packet(wire, PacketKind::Ip, timestamp += 1000);
            }
            if (scenario == 1)
            {
                require(exchanges.empty() && !earlyAcceptance.has_value(),
                    "HTTP/3 exposed protected evidence before the application exported secrets");
                import();
                engine.expire(timestamp + 1000000);
            }
            if (scenario == 2)
                engine.httpSpy(nullptr);
            engine.expire(timestamp + 2000000, true);
            if (fixture.contains("accepted"))
            {
                // A late key-log flush must resolve 0-RTT before processing the queued connection close.
                const bool accepted = fixture["accepted"].get<bool>();
                require(earlyAcceptance == accepted, "Connections lost the authenticated QUIC 0-RTT decision");
                require(exchanges.size() == 4 && spy.failed == 0 && std::ranges::any_of(exchanges,
                    [accepted](const auto& item)
                    {
                        const auto& exchange = item.second;
                        return exchange.target == "/early" && exchange.state == "complete" &&
                            exchange.note.contains("accepted QUIC 0-RTT") == accepted;
                    }), "Late QUIC secrets lost or misclassified the resumed HTTP/3 request");
                continue;
            }
            require(scenario != 6 || padded, "The HTTP/3 padding fixture did not exercise a Handshake datagram");
            if (scenario == 3 || scenario == 5)
            {
                require(exchanges.size() == 1 && exchanges.begin()->second.state == "encrypted" &&
                    exchanges.begin()->second.requestBody.empty(), "Unauthenticated QUIC data became HTTP");
                continue;
            }
            if (scenario == 4)
            {
                require(std::ranges::any_of(exchanges, [](const auto& item)
                    { return item.second.target == "/request/5" && item.second.state == "partial"; }),
                    "Missing HTTP/3 stream bytes were reported as complete");
                continue;
            }
            if (exchanges.size() != 6 || spy.decoded != 1 || spy.failed != 0 || spy.withoutSecrets != 0)
            {
                std::string detail = "HTTP/3 fixture " + fixture["version"].dump() + "/" +
                    fixture["cipher"].dump() + " scenario " + std::to_string(scenario) + " decoded " +
                    std::to_string(spy.decoded.load()) + " failed " + std::to_string(spy.failed.load());
                for (const auto& [id, exchange] : exchanges)
                    detail += "; " + exchange.target + " " + exchange.state + " " + exchange.note;
                throw std::runtime_error(detail);
            }
            for (const auto& [id, exchange] : exchanges)
                require(exchange.state == "complete" && exchange.version == "HTTP/3" && exchange.status == 200 &&
                    exchange.method == "POST" && exchange.requestBytes + 9 == exchange.responseBytes &&
                    exchange.requestBody.size() <= 1024 && exchange.responseBody.size() <= 1024 &&
                    exchange.requestHeaders.find("Bearer secret") == std::string::npos,
                    "HTTP/3 reassembly, redaction, or body limits failed");
            require(counters.bufferedBytes == 0 && counters.activeFlows == 0,
                "HTTP/3 expiry retained flow memory");
        }
    }
}
}
