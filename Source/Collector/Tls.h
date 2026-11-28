#pragma once

#include "Model.h"
#include <functional>

namespace Cipherazzi
{
inline constexpr std::array<uint8_t, 32> HelloRetryRandom{
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};

struct Hello
{
    uint8_t type{};
    bool client{};
    bool retry{};
    bool ech{};
    std::array<uint8_t, 32> random{};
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
bool applyHandshake(Observation& observation, const Hello& message, bool client, bool legacy, int64_t timestampUs);
bool parseHello(Bytes bytes, Hello& hello, bool dtls = false);

bool parseKeyExchange(Bytes bytes, uint16_t version, uint32_t cipher, Observation::Crypto& crypto);

class TlsStream
{
public:
    // Each message is passed once and then discarded, so a receiver may move its evidence out.
    using Sink = std::function<void(Hello&)>;
    bool feed(Bytes bytes, const Sink& sink);
    bool feedHandshake(Bytes bytes, const Sink& sink);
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
    bool parseHandshake(const Sink& sink);
    bool legacyRecords(size_t& consumed, const Sink& sink);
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
