#pragma once

#include <array>
#include <atomic>
#include <compare>
#include <cstdint>
#include <span>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct _FILETIME;

namespace Cipherazzi
{
using Bytes = std::span<const uint8_t>;

// Reserve the stream record header and metadata within Packet Monitor's 9000-byte read buffer.
inline constexpr uint16_t PacketMonitorCaptureLimit = 9000 - 64;

// Shared time-unit conversions and operational bounds.
inline constexpr int64_t MicrosecondsPerMillisecond = 1000;
inline constexpr int64_t MicrosecondsPerSecond = 1000000;
inline constexpr int64_t MicrosecondsPerMinute = 60 * MicrosecondsPerSecond;
inline constexpr int64_t MicrosecondsPerDay = 86400 * MicrosecondsPerSecond;
inline constexpr uint64_t FileTimeTicksPerSecond = 10000000ULL;
inline constexpr uint64_t FileTimeEpochOffsetTicks = 116444736000000000ULL;
inline constexpr int64_t MaximumTimestampUs = 253402300799999999LL;

inline constexpr int64_t InspectionWindowUs = 30 * MicrosecondsPerSecond;
inline constexpr int64_t DefaultFlowIdleUs = 120 * MicrosecondsPerSecond;
inline constexpr size_t DefaultMaxFlows = 32768;
inline constexpr size_t DefaultMemoryLimitBytes = 128 * 1024 * 1024;
inline constexpr uint32_t DefaultRetentionDays = 30;
inline constexpr uint64_t DefaultRetentionMegabytes = 512;
inline constexpr uint64_t DefaultRetentionBytes = DefaultRetentionMegabytes * 1024 * 1024;
inline constexpr uint32_t DefaultHttpSpyDays = 7;
inline constexpr uint64_t DefaultHttpSpyMegabytes = 1024;
inline constexpr uint64_t DefaultHttpSpyBytes = DefaultHttpSpyMegabytes * 1024 * 1024;
inline constexpr size_t DefaultHttpSpyBodyBytes = 65536;
inline constexpr size_t MaximumHttpHeadBytes = 65536;
inline constexpr size_t MaximumConfigBytes = 256 * 1024;
inline constexpr size_t MaximumEndpointReportBytes = 2 * 1024 * 1024;
inline constexpr size_t MaximumStreamInspectionBytes = 256 * 1024;
inline constexpr size_t MaximumExtendedPathChars = 32768;
inline constexpr size_t MaximumDnsNameLength = 253;

// Shared SQLite journal format and timeout constants.
inline constexpr int64_t CollectorApplicationId = 0x435A5A49;
inline constexpr int CollectorSchemaVersion = 6;
inline constexpr int64_t HttpSpyApplicationId = 0x48545050;
inline constexpr int HttpSpySchemaVersion = 4;
inline constexpr int SqliteBusyTimeoutMs = 2000;

// Shared link, network, transport, and TLS/QUIC wire constants.
inline constexpr size_t EthernetHeaderBytes = 14;
inline constexpr size_t VlanTagBytes = 4;
inline constexpr uint16_t EtherTypeIpv4 = 0x0800;
inline constexpr uint16_t EtherTypeVlan = 0x8100;
inline constexpr uint16_t EtherTypeIpv6 = 0x86dd;
inline constexpr uint16_t EtherTypeQinQ = 0x88a8;
inline constexpr uint16_t EtherTypeEapol = 0x888e;
inline constexpr uint16_t EtherTypeMacsec = 0x88e5;
inline constexpr uint16_t EtherTypeRoceV1 = 0x8915;
inline constexpr size_t Ipv4MinimumBytes = 20, Ipv6HeaderBytes = 40;
inline constexpr uint16_t Ipv4OffsetMask = 0x1fff, Ipv4MoreFragments = 0x2000;
inline constexpr uint16_t Ipv4FragmentMask = Ipv4OffsetMask | Ipv4MoreFragments;
constexpr size_t ipv4HeaderBytes(uint8_t first) { return (first & 15) * 4ULL; }
inline constexpr uint8_t IpProtocolTcp = 6;
inline constexpr uint8_t IpProtocolUdp = 17;
inline constexpr uint8_t IpProtocolFragment = 44;
inline constexpr uint8_t IpProtocolGre = 47;
inline constexpr uint8_t IpProtocolEsp = 50;
inline constexpr uint8_t IpProtocolAh = 51;
inline constexpr uint8_t IpProtocolL2tp = 115;
inline constexpr uint8_t IpProtocolSctp = 132;
inline constexpr int MaximumIpv6Extensions = 8;
inline constexpr size_t Ipv6FragmentBytes = 8;
inline constexpr uint16_t Ipv6OffsetMask = 0xfff8, Ipv6MoreFragments = 1;
inline constexpr uint16_t Ipv6FragmentMask = Ipv6OffsetMask | Ipv6MoreFragments;
constexpr bool isTcpOrUdp(int protocol) { return protocol == IpProtocolTcp || protocol == IpProtocolUdp; }
constexpr bool isIpv6Extension(uint8_t protocol)
{
    // Hop-by-hop, routing, destination options and authentication headers can precede a fragment.
    return protocol == 0 || protocol == 43 || protocol == 60 || protocol == IpProtocolAh;
}
inline constexpr uint8_t TcpFlagFin = 0x01;
inline constexpr uint8_t TcpFlagSyn = 0x02;
inline constexpr uint8_t TcpFlagRst = 0x04;
inline constexpr uint8_t TcpFlagAck = 0x10;
inline constexpr uint16_t Ssl20Version = 0x0002;
inline constexpr uint16_t Ssl30Version = 0x0300;
inline constexpr uint16_t Tls10Version = 0x0301;
inline constexpr uint16_t Tls11Version = 0x0302;
inline constexpr uint16_t Tls12Version = 0x0303;
inline constexpr uint16_t Tls13Version = 0x0304;
inline constexpr uint16_t Dtls10Version = 0xfeff;
inline constexpr uint16_t Dtls12Version = 0xfefd;
inline constexpr uint16_t Dtls13Version = 0xfefc;
inline constexpr uint8_t TlsRecordChangeCipherSpec = 20;
inline constexpr uint8_t TlsRecordAlert = 21;
inline constexpr uint8_t TlsRecordHandshake = 22;
inline constexpr uint8_t TlsRecordApplicationData = 23;
using TlsRandom = std::array<uint8_t, 32>;
inline constexpr size_t TlsHelloPrefixBytes = sizeof(uint16_t) + TlsRandom{}.size();
inline constexpr size_t TlsRecordHeaderBytes = 5;
inline constexpr size_t TlsHandshakeHeaderBytes = 4;
inline constexpr size_t DtlsRecordHeaderBytes = 13;
inline constexpr size_t DtlsHandshakeHeaderBytes = 12;
inline constexpr size_t TlsMaximumRecordBytes = 18432;
inline constexpr size_t TlsMaximumHandshakeBytes = 131072;
inline constexpr size_t TlsMaximumHandshakeBufferBytes = TlsMaximumHandshakeBytes + TlsHandshakeHeaderBytes;
inline constexpr uint32_t QuicVersion1 = 1;
inline constexpr uint32_t QuicVersion2 = 0x6b3343cf;
constexpr bool isQuicDraft(uint32_t version) { return version >= 0xff00001b && version <= 0xff000022; }
constexpr bool isQuicVersion(uint32_t version)
{
    return version == QuicVersion1 || version == QuicVersion2 || isQuicDraft(version);
}
inline constexpr size_t QuicMaxConnectionIdLength = 20;
inline constexpr uint64_t Fnv1a64OffsetBasis = 14695981039346656037ULL;
inline constexpr uint64_t Fnv1a64Prime = 1099511628211ULL;

constexpr bool isLegacyDtlsVersion(uint16_t version)
{
    return version == Dtls10Version || version == Dtls12Version;
}

constexpr bool isTlsRecordType(uint8_t type)
{
    return type >= TlsRecordChangeCipherSpec && type <= TlsRecordApplicationData;
}

struct Endpoint
{
    std::array<uint8_t, 16> address{};
    uint16_t port{};
    uint8_t family{4};
    auto operator<=>(const Endpoint&) const = default;
    std::string text() const;
};

struct FlowKey
{
    Endpoint a;
    Endpoint b;
    auto operator<=>(const FlowKey&) const = default;
    static FlowKey make(Endpoint source, Endpoint destination);
};

struct FlowHash
{
    size_t operator()(const FlowKey& key) const noexcept;
};

inline constexpr size_t OwnerChangeLimit = 8192;

struct OwnerChange
{
    std::optional<FlowKey> flow;
    uint32_t pid{};
    int64_t sinceUs{};
    uint8_t sides{3}; // FlowKey a and b occupy bits 0 and 1.
};

struct Owner
{
    uint32_t pid{};
    int64_t startedUs{};
    std::string name;
    std::string path;
    std::string evidence;
    std::string account;
    std::string accountDomain;
    std::string accountSid;
    std::string serviceName;

    // Uncertain lifetime evidence explicitly revokes an earlier attribution.
    bool ambiguous{};
    size_t memory() const;
    bool operator==(const Owner&) const = default;
};

struct NegotiationStage
{
    struct KeyShare
    {
        uint16_t group{}, bytes{};
    };
    enum class Type : uint8_t { ClientHello, HelloRetryRequest, ServerHello };
    Type type{};
    int64_t timestampUs{};
    uint32_t handshakeBytes{};
    uint16_t legacyVersion{};
    int selectedVersion{-1}, cipherId{-1}, selectedGroupId{-1};
    bool ech{};
    std::string sni, alpn;
    std::vector<uint16_t> versions, groups, signatures, certificateSignatures, extensions;
    std::vector<uint32_t> ciphers;
    std::vector<KeyShare> keyShares;
    size_t memory() const;
};

struct ProtocolEvidence;

struct Observation
{
    enum class Protocol : uint8_t
    {
        Tls, Ssh, Unknown, WireGuard, Ike, OpenVpn, Smb, Rdp, Tds, Kerberos, Ldap, IkeV1, Http, Rpc, Smtp, Imap,
        Pop3, Ftp, PostgreSql, MySql, Ipsec, Dns, Radius, Redis, MongoDb, Mqtt, Amqp, Kafka,
        Snmp, Eapol, Xmpp, Stun, Turn, Ssh1, GoogleQuic, Sctp, RdpUdp, Pptp, L2tp, Macsec
    };
    Protocol protocol{Protocol::Tls};
    bool udp{};
    bool loopback{};
    struct SshPeer
    {
        std::string banner;
        std::array<std::string, 10> algorithms;
        bool kexInit{}, newKeys{}, firstKexPacketFollows{};
    };
    struct Ssh
    {
        SshPeer peers[2];
        std::array<std::string, 8> selected;
        std::string noCommon;
        std::string hostKeyType, hostKeySha256, exchangeSignature, hostCertificate;
        std::vector<uint8_t> pendingReply;
        int hostKeyBits{};
        uint32_t serverKeyBits{}, cipherMask{}, authenticationMask{};
        int legacyCipher{-1};
        bool observed{}, rolesKnown{}, pendingReplySpeculative{};
        size_t memory() const;
    };
    std::shared_ptr<Ssh> ssh;
    std::shared_ptr<const ProtocolEvidence> vpn;
    std::shared_ptr<const ProtocolEvidence> application;
    struct Raw
    {
        size_t sampleBytes{};
        double entropy{};
        int direction{};
        bool possibleEncryption{};
    } raw;
    uint64_t flowId{};
    int64_t firstUs{};
    int64_t lastUs{};
    int64_t ownershipUntilUs{}; // Live capture receipt bounds coarse packet timestamps for ownership only.
    Endpoint source;
    Endpoint destination;
    Owner sourceOwner;
    Owner destinationOwner;
    uint8_t ownerSides{3}; // Ownership corrections inspect only the selected source and destination endpoints.
    uint16_t version{};
    uint32_t cipher{};
    uint16_t dtlsVersion{};
    bool dtlsCookie{};
    std::string sni;
    std::string offeredVersions;
    std::string offeredCiphers;
    std::string offeredAlpn;
    std::string selectedAlpn;
    std::string state;
    std::string detail;
    bool quic{};
    uint32_t quicVersion{};
    std::string quicOriginalId, quicClientId, quicServerId, quicRetryId;
    bool quicRetry{};
    int64_t quicRetryUs{};
    struct QuicPath
    {
        Endpoint source, destination;
        int64_t firstUs{}, lastUs{};
        uint64_t packets{};
    };
    std::vector<QuicPath> quicPaths;
    uint32_t quicPathsDropped{};
    bool clientHello{};
    bool serverHello{};
    bool echOffered{};
    bool smbOffered{};
    bool retrySeen{};
    struct Crypto
    {
        std::string offeredGroups, offeredSignatures, offeredCertificateSignatures, offeredKeyShares;
        std::string clientExtensions, serverExtensions, offeredPskModes;
        std::vector<uint16_t> srtpProfiles;
        int selectedSrtpProfile{-1};
        std::string group, signature, clientSignature, downgrade, serverCiphers;
        std::vector<uint8_t> clientSession, serverSession;
        std::vector<std::shared_ptr<const std::vector<uint8_t>>> serverCertificates, clientCertificates;
        std::vector<NegotiationStage> stages;
        uint32_t stagesDropped{};
        int groupId{-1}, dhBits{-1}, selectedPsk{-1}, pskOffers{-1}, compression{-1};
        int emsOffered{-1}, emsSelected{-1}, earlyDataOffered{-1}, certificateRequested{-1};
        std::optional<bool> earlyDataAccepted;
        int clientCertificatePresented{-1}, secureRenegotiation{-1}, ticketOffered{-1};
        int alertLevel{-1}, alertCode{-1}, ssl2ErrorCode{-1}, retryGroupId{-1};
        std::string alertSide, ssl2ErrorSide;
        int64_t clientHelloUs{}, serverHelloUs{}, retryUs{}, alertUs{}, ssl2ErrorUs{};
        bool legacyHello{}, sessionHit{};
        size_t memory() const;
    } crypto;
    int64_t endedUs{};
    std::string closeReason;
    bool lifecycleOnly{};
    size_t memory() const;

    // Only ordinary IP socket transports can be matched against Windows TCP and UDP owners.
    bool hasSocket() const
    {
        return source.family && protocol != Protocol::Ipsec && protocol != Protocol::Sctp &&
            !(protocol == Protocol::Pptp && !source.port) && !(protocol == Protocol::L2tp && !udp);
    }

    // Whether the flow's own messages have identified its protocol.
    bool recognized() const
    {
        return clientHello || serverHello || crypto.ssl2ErrorCode >= 0 || application || vpn ||
            (ssh && ssh->observed);
    }

    // An SSL 2.0 server hello selects no cipher; the client names its choice in a later message.
    bool cipherSelected() const { return serverHello && (cipher || version != Ssl20Version); }
};

struct EndpointReport
{
    Endpoint local, remote;
    int64_t processStartedUs{}, startedUs{};
    bool client{}, quic{}, success{};
    bool raw{}, udp{};
    bool partial{}, connection{}, roleKnown{true};
    bool correlatable{true};
    uint16_t dtlsVersion{};
    std::string peerName;
    Owner owner;
    std::string algorithm, mode;
    int keyBits{};
    int version{}, cipher{}, signature{-1}, localSignature{-1}, group{-1}, peerVerified{-1};
    std::string alpn, quicId;
    std::vector<std::shared_ptr<const std::vector<uint8_t>>> serverCertificates, clientCertificates;
    size_t memory() const;
};

struct EndpointEvent
{
    std::string id, provider, kind, result, peer, protocol, cipher, certificateId, detail;
    std::shared_ptr<const EndpointReport> report;
    uint32_t pid{};
    uint16_t port{};
    int64_t timestampUs{};
    size_t memory() const;
};

struct Counters
{
    std::atomic<uint64_t> packets{};
    std::atomic<uint64_t> bytes{};
    std::atomic<uint64_t> captureLost{};
    std::atomic<uint64_t> queueLost{};
    std::atomic<uint64_t> truncated{};
    std::atomic<uint64_t> malformed{};
    std::atomic<uint64_t> fragments{};
    std::atomic<uint64_t> unsupported{};
    std::atomic<uint64_t> flowLimit{};
    std::atomic<uint64_t> reassemblyLimit{};
    std::atomic<uint64_t> observations{};
    std::atomic<uint64_t> storageLost{};
    std::atomic<uint64_t> processEventsLost{};
    std::atomic<uint64_t> activeFlows{};
    std::atomic<uint64_t> bufferedBytes{};
    std::atomic<uint64_t> telemetryLost{};
};

uint16_t be16(Bytes bytes, size_t offset);
uint32_t be24(Bytes bytes, size_t offset);
uint32_t be32(Bytes bytes, size_t offset);
uint16_t little16(Bytes bytes, size_t offset);
uint32_t little32(Bytes bytes, size_t offset);
uint32_t crc32Update(uint32_t value, Bytes bytes);
uint32_t crc32c(Bytes bytes);
uint64_t little64(Bytes bytes, size_t offset);

// Removes an Ethernet header and up to two VLAN tags, leaving the payload, and returns the EtherType; a frame
// too short for them returns nothing. Each tag's identifier is stored when the caller asks for them.
[[nodiscard]] std::optional<uint16_t> stripEthernet(Bytes& frame, std::array<uint16_t, 2>* vlans = nullptr);

// Places a fragment into a partly received message, where `present` marks the bytes already held. Bytes that
// arrive again must match what is held: the result is the number of new bytes, or nothing on a contradiction.
[[nodiscard]] std::optional<size_t> placeFragment(std::vector<uint8_t>& bytes,
    std::vector<uint8_t>& present, size_t offset, Bytes fragment);
std::string hex16(uint16_t value);
std::string hex24(uint32_t value);
std::string hex32(uint32_t value);
std::string hex(Bytes bytes);
[[nodiscard]] bool unhex(std::string_view text, std::vector<uint8_t>& out);
std::string versionName(uint16_t version);
std::string cipherName(uint32_t cipher);
int cipherId(std::string_view name);
std::string groupName(uint16_t group);
std::string signatureName(uint16_t signature);

// Append the same names to a list without building a temporary string for each.
void appendGroupName(std::string& output, uint16_t group);
void appendSignatureName(std::string& output, uint16_t signature);
std::string utf8(std::wstring_view value);
int64_t filetimeUs(uint64_t ticks);
int64_t filetimeUs(const _FILETIME& value);
int64_t nowUs();
}
