#pragma once

#include "Model.h"
#include <functional>

namespace Cipherazzi
{
inline constexpr TlsRandom HelloRetryRandom{
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

inline constexpr uint8_t TlsClientHello = 1, TlsServerHello = 2, DtlsHelloVerifyRequest = 3;
inline constexpr uint8_t TlsEncryptedExtensions = 8, TlsCertificate = 11, TlsServerKeyExchange = 12;
inline constexpr uint8_t TlsCertificateRequest = 13, TlsServerHelloDone = 14, TlsCertificateVerify = 15;
inline constexpr uint8_t TlsFinished = 20, TlsKeyUpdate = 24;
constexpr bool isTlsHello(uint8_t type) { return type == TlsClientHello || type == TlsServerHello; }

namespace TlsExtension
{
inline constexpr uint16_t ServerName = 0, SupportedGroups = 10, SignatureAlgorithms = 13, UseSrtp = 14, Alpn = 16;
inline constexpr uint16_t ExtendedMasterSecret = 23, SessionTicket = 35, PreSharedKey = 41, EarlyData = 42;
inline constexpr uint16_t SupportedVersions = 43, PskKeyExchangeModes = 45, SignatureAlgorithmsCert = 50, KeyShare = 51;
inline constexpr uint16_t EncryptedClientHello = 0xfe0d, RenegotiationInfo = 0xff01;
}

struct Hello
{
    uint8_t type{};
    bool client{};
    bool retry{};
    bool ech{};
    bool smbOffered{};
    TlsRandom random{};
    uint16_t version{};
    uint32_t cipher{};
    uint16_t dtlsVersion{};
    std::string sni;
    std::string versions;
    std::string ciphers;
    std::string alpn;
    Observation::Crypto crypto;
    NegotiationStage stage;
    std::vector<uint8_t> body;
};

// Hello::type is a handshake message type, or one of these markers: the SSL 2.0 message in which the client names
// the cipher it chose, and the other cleartext record types.
inline constexpr uint8_t Ssl2Error = 251, ClientMasterKey = 252, AlertRecord = 254;

// Applies a hello to an observation; the rvalue form moves the hello's evidence instead of copying it.
void applyHello(Observation& observation, const Hello& hello, int64_t timestampUs);
void applyHello(Observation& observation, Hello&& hello, int64_t timestampUs);

// Applies a cleartext message that follows the hellos: an alert or, when the caller says
// TLS 1.2 or earlier leaves them visible, a certificate, key exchange, or certificate request. Returns false
// when a key exchange or certificate verification does not parse.
[[nodiscard]] bool applyHandshake(Observation& observation, const Hello& message,
    bool client, bool legacy, int64_t timestampUs);
[[nodiscard]] bool parseHello(Bytes bytes, Hello& hello, bool dtls = false);

[[nodiscard]] bool parseKeyExchange(Bytes bytes, uint16_t version, uint32_t cipher, Observation::Crypto& crypto);

class TlsStream
{
public:
    // Each message is passed once and then discarded, so a receiver may move its evidence out.
    using Sink = std::function<void(Hello&)>;
    bool feed(Bytes bytes, const Sink& sink);
    [[nodiscard]] bool feedHandshake(Bytes bytes, const Sink& sink);
    size_t memory() const;
    bool malformed() const { return malformed_; }
    bool limited() const { return limited_; }

    // The bounded plaintext scan ended without finding a record, so the stream held no handshake to lose.
    bool unmatched() const { return unmatched_; }
    bool finished() const { return finished_; }
    void selectVersion(uint16_t version) { version_ = version; }
    void expectTls() { knownTls_ = true; }

private:

    // SSL 2.0 records are recognized in the bounded plaintext scan and after a hello in that format.
    enum class Legacy : uint8_t { Start, Hello, None };
    [[nodiscard]] bool parseHandshake(const Sink& sink);
    [[nodiscard]] bool legacyRecords(size_t& consumed, const Sink& sink);
    std::vector<uint8_t> records_;
    std::vector<uint8_t> handshake_;
    size_t scanned_{};
    Legacy legacy_{};
    bool synchronized_{};
    bool knownTls_{};
    bool finished_{};
    bool malformed_{};
    bool limited_{};
    bool unmatched_{};
    bool afterCcs_{};
    uint16_t version_{};
};
}
