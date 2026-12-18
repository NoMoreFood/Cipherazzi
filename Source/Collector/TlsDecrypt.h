#pragma once

#include "KeyLog.h"
#include <windows.h>
#include <bcrypt.h>
#include <deque>
#include <functional>
#include <memory>
#include <string>

namespace Cipherazzi
{
namespace TlsDetail
{
inline constexpr uint16_t Aes128Gcm = 0x1301, Aes256Gcm = 0x1302, ChaCha20Poly1305 = 0x1303;
constexpr bool supportedSuite(uint32_t id) { return id >= Aes128Gcm && id <= ChaCha20Poly1305; }
constexpr size_t keyBytes(uint32_t id) { return id == Aes128Gcm ? 16 : 32; }

struct KeyCloser { void operator()(BCRYPT_KEY_HANDLE key) const { BCryptDestroyKey(key); } };
using Key = std::unique_ptr<std::remove_pointer_t<BCRYPT_KEY_HANDLE>, KeyCloser>;
Key makeKey(BCRYPT_ALG_HANDLE algorithm, Bytes bytes, const char* error);

// HMAC and TLS 1.3 HKDF-Expand-Label with an empty context, also used for QUIC Initial keys.
std::vector<uint8_t> hmac(bool sha384, Bytes key, Bytes data);
std::vector<uint8_t> expandLabel(bool sha384, Bytes secret, std::string_view label, size_t length);
inline void applySequence(std::array<uint8_t, 12>& nonce, uint64_t sequence)
{
    for (size_t i = 0; i < sizeof(sequence); ++i)
        nonce[nonce.size() - 1 - i] ^= static_cast<uint8_t>(sequence >> (8 * i));
}
void chachaBlock(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t output[64]);
}

// Opens records protected by AES-GCM or ChaCha20-Poly1305.
class Aead
{
public:
    enum class Kind : uint8_t { None, AesGcm, ChaCha };
    Aead() = default;
    Aead(Kind kind, Bytes key);
    [[nodiscard]] bool open(Bytes nonce, Bytes aad, Bytes sealed, std::vector<uint8_t>& plain) const;
    explicit operator bool() const { return kind_ != Kind::None; }

private:
    Kind kind_{};
    TlsDetail::Key handle_;
    std::array<uint8_t, 32> key_{};
};

// Follows one TLS 1.2 or 1.3 connection from its cleartext hellos and decrypts application data using secrets that
// the application exported. Directions are numbered 0 for client to server and 1 for server to client.
class TlsDecryptor
{
public:
    enum class State : uint8_t { Running, Unsupported, Failed };
    using Sink = std::function<void(int direction, Bytes plaintext, int64_t timestampUs)>;
    TlsDecryptor(const KeyLog& keys, size_t queueLimit);
    void feed(int direction, Bytes bytes, int64_t timestampUs, const Sink& sink);

    // Looks for secrets again when the key log has grown since the last attempt.
    void retry(const Sink& sink);
    State state() const { return state_; }
    bool finished() const { return state_ == State::Unsupported || state_ == State::Failed; }
    bool waiting() const { return !sides_[0].queue.empty() || !sides_[1].queue.empty(); }
    std::string reason() const;
    const std::string& serverName() const { return serverName_; }
    uint16_t version() const { return version_; }
    int64_t timestampUs() const { return recordUs_; }
    size_t memory() const;

private:
    enum class Result : uint8_t { Done, NeedSecrets };
    struct Suite
    {
        Aead::Kind kind{};
        size_t keyBytes{}, ivBytes{};
        bool sha384{};
    };
    struct Record { std::vector<uint8_t> bytes; int64_t timestampUs{}; };
    struct Side
    {
        std::vector<uint8_t> buffer, handshake;
        std::deque<Record> queue;
        size_t queued{};
        Aead aead;
        std::array<uint8_t, 12> iv{};
        std::vector<uint8_t> secret;
        uint64_t sequence{};
        bool protectedRecords{}, application{};
    };
    void record(int direction, uint8_t type, Bytes fragment, const Sink& sink);
    void drain(const Sink& sink);
    [[nodiscard]] Result handle(int direction, uint8_t type, Bytes fragment, const Sink& sink);
    [[nodiscard]] Result openRecord(int direction, uint8_t type, Bytes fragment, const Sink& sink);
    [[nodiscard]] bool clearHandshake(int direction);
    [[nodiscard]] bool handshakeMessages(int direction, bool encrypted);
    [[nodiscard]] bool parseClientHello(Bytes body);
    [[nodiscard]] bool parseServerHello(Bytes body);
    [[nodiscard]] bool secretsFor(int direction);
    void install13(Side& side, Bytes secret) const;
    void fail(State state, std::string reason);
    const KeyLog& keys_;
    size_t queueLimit_;
    Side sides_[2];
    std::optional<TlsSecrets> secrets_;
    std::vector<uint8_t> keyBlock_;
    TlsRandom clientRandom_{}, serverRandom_{};
    std::string serverName_, reason_;
    uint64_t generation_{};
    int64_t recordUs_{};
    uint16_t version_{};
    Suite suite_;
    State state_{State::Running};
    bool haveClient_{}, haveServer_{}, tls13_{}, earlyDataOffered_{};
};
}
