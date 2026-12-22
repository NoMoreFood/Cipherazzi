#pragma once

#include "Crypto.h"
#include "Cleartext.h"
#include "Http2.h"
#include "DatabaseProtocol.h"
#include "Rdma.h"
#include "SmbPipe.h"

namespace Cipherazzi
{
[[nodiscard]] bool parseSmb(Bytes bytes, Json& fields, bool& limited);
[[nodiscard]] bool parsePptpControl(Bytes bytes, Json& fields);

// Derives the outcomes that depend on both peers' messages from a connection's merged evidence.
void resolveNegotiation(Json& fields);

struct FramedMessage
{
    enum class Kind
    {
        Tls,
        OpenVpn,
        Pptp,
        Smb,
        Rdp,
        Tds,
        Kerberos,
        Ldap,
        Http,
        Rpc,
        Smtp,
        Imap,
        Pop3,
        Ftp,
        Xmpp,
        Redis, MongoDb, Mqtt, Amqp, Kafka, Dns,
        PostgreSql,
        MySql
    };
    Kind kind{};
    Bytes payload;
    Json fields;
    uint32_t ldapMessageId{};
};

class FramedStream
{
public:
    using Sink = std::function<bool(const FramedMessage&)>;
    [[nodiscard]] bool feed(Bytes bytes, const Sink& sink);
    FramedStream() = default;
    void configurePort(uint16_t port) { servicePort_ = port; }
    size_t memory() const
    {
        return buffer_.capacity() + tdsMessage_.capacity() + (database_ ? database_->memory() : 0) +
            (iwarp_ ? iwarp_->memory() : 0) + (http2_ ? sizeof(*http2_) + http2_->memory() : 0);
    }
    bool limited() const
    {
        return limited_ || (database_ && database_->limited()) || (iwarp_ && iwarp_->limited()) ||
            (http2_ && http2_->limited());
    }
    bool finished() const
    {
        return mode_ == Mode::Finished || (http_ && http_->upgrade == HttpState::Upgrade::Other) ||
            (database_ && database_->finished()) || (iwarp_ && iwarp_->finished());
    }

private:
    friend class FramedConnection;
    FramedStream(HttpState& http, DatabaseNegotiation& database, SmbPipeInspection& pipes, UpgradeState& upgrade,
        int direction, uint16_t sourcePort, uint16_t destinationPort) :
        databaseState_(&database), databaseDirection_(direction), http_(&http), httpDirection_(direction),
        smbPipes_(&pipes), smbDirection_(direction), upgrade_(&upgrade), server_(isCleartextServicePort(sourcePort))
    {
        auto startup = [](uint16_t port)
        {
            return port == 53 || port == 1883 || port == 8883 || port == 5672 || port == 5671 ||
                port == 6379 || port == 6380 || port == 27017 || port == 9092 || port == 9093;
        };
        startupServer_ = startup(sourcePort);
        startupPort_ = startupServer_ ? sourcePort : startup(destinationPort) ? destinationPort : 0;
        for (const auto port : {sourcePort, destinationPort})
            if (isCleartextServicePort(port))
                servicePort_ = port;
    }
    enum class Mode
    {
        Probe, Direct, Tds, Rdp, RdpData, Smb, OpenVpn, Pptp, Kerberos, Ldap, Text, Rpc, Kafka, Xmpp, Finished
    };
    Mode mode_{};
    std::unique_ptr<IwarpStream> iwarp_;
    DatabaseNegotiation* databaseState_{};
    int databaseDirection_{};
    std::unique_ptr<DatabaseStream> database_;
    std::vector<uint8_t> buffer_, tdsMessage_;
    uint8_t tdsPacketId_{}, tdsPacketType_{}, tdsSspiMessages_{};
    uint32_t ldapStartTlsResponseId_{};
    bool limited_{}, netbios_{}, tdsTls_{}, tdsPreloginSeen_{}, tdsLoginSeen_{}, rdpRequest_{}, rdpMcsSeen_{},
        ldapBound_{};
    uint8_t rdpPackets_{};
    CleartextProtocol textProtocol_{};
    HttpState* http_{};
    int httpDirection_{};
    std::unique_ptr<Http2Stream> http2_;
    SmbPipeInspection* smbPipes_{};
    int smbDirection_{};
    UpgradeState* upgrade_{};
    bool server_{};
    uint16_t servicePort_{}, startupPort_{};
    bool startupServer_{};
    size_t textBodyRemaining_{}, textChunkRemaining_{};
    unsigned textAuthStep_{};
    bool textChunked_{}, textChunkLast_{}, textChunkCrLf_{};
};

// One immovable owner keeps both parsers and every shared negotiation alive for the same connection.
class FramedConnection
{
public:
    using Sink = std::function<bool(int, const FramedMessage&)>;
    explicit FramedConnection(uint16_t firstPort = 0, uint16_t secondPort = 0) : streams_{
        FramedStream(http_, database_, smbPipes_, upgrade_, 0, firstPort, secondPort),
        FramedStream(http_, database_, smbPipes_, upgrade_, 1, secondPort, firstPort)} {}
    FramedConnection(const FramedConnection&) = delete;
    FramedConnection& operator=(const FramedConnection&) = delete;
    [[nodiscard]] bool feed(int direction, Bytes bytes, const Sink& sink);
    bool finished() const { return streams_[0].finished() && streams_[1].finished(); }
    bool limited() const { return streams_[0].limited() || streams_[1].limited(); }
    bool tunnel() const { return http_.upgrade == HttpState::Upgrade::Tunnel; }
    int databaseClient() const { return database_.client; }
    size_t memory() const;

private:
    HttpState http_;
    DatabaseNegotiation database_;
    SmbPipeInspection smbPipes_;
    UpgradeState upgrade_;
    FramedStream streams_[2];
};
}
