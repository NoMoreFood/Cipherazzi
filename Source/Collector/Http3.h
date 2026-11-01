#pragma once

#include "HttpSpy.h"
#include "Qpack.h"
#include "Quic.h"
#include <bitset>
#include <map>

namespace Cipherazzi
{
// Passive HTTP/3 decoding shares the engine's flow lifetime and memory budget.
class Http3Flow
{
public:
    Http3Flow(HttpSpy& owner, const Observation& observation);
    void hello(const Hello& hello);
    void feed(Bytes datagram, bool client, size_t cidLength, int64_t timestampUs, size_t budget);
    void tick(int64_t timestampUs);
    void finish(int64_t timestampUs, std::string_view note = {});
    size_t memory() const;
    bool active() const { return !done_; }
    bool waiting() const { return !queue_.empty(); }
    const auto& ids() const { return ids_; }

private:
    enum class Epoch { Handshake, Early, Application };
    struct KeyCloser { void operator()(BCRYPT_KEY_HANDLE key) const { BCryptDestroyKey(key); } };
    struct Protection
    {
        Aead aead;
        std::unique_ptr<std::remove_pointer_t<BCRYPT_KEY_HANDLE>, KeyCloser> header;
        std::vector<uint8_t> secret, hp;
        std::array<uint8_t, 12> iv{};
    };
    struct PacketSpace
    {
        Protection current, previous;
        uint64_t expected{}, phaseStart{};
        std::bitset<4096> received;
        bool phase{};
    };
    struct Stream
    {
        uint64_t consumed{}, highest{}, type{UINT64_MAX}, frameType{}, remaining{};
        std::optional<uint64_t> finalSize, required, pushKey;
        std::map<uint64_t, std::vector<uint8_t>> fragments;
        std::vector<uint8_t> buffer, block;
        int64_t firstUs{}, lastUs{}, blockUs{};
        bool inFrame{}, blocked{}, ended{}, headers{}, trailers{}, early{};
        size_t memory() const;
    };
    struct Direction
    {
        PacketSpace handshake, application;
        Stream crypto;
        QpackDecoder qpack;
        std::map<uint64_t, Stream> streams;
        std::optional<uint64_t> control, encoder, decoder;
        bool settings{};
    };
    struct Request
    {
        HttpExchange exchange;
        std::optional<uint64_t> pushStream;
        bool started{}, requestDone{}, responseDone{}, canceled{};
    };
    struct Packet
    {
        std::vector<uint8_t> bytes;
        size_t numberOffset{};
        int direction{};
        Epoch epoch{};
        int64_t timestampUs{};
    };
    Protection protect(Bytes secret, bool header = true) const;
    bool keys(Protection& protection, int direction, Epoch epoch);
    bool packet(const Packet& packet);
    bool frames(Bytes bytes, int direction, Epoch epoch, int64_t timestampUs);
    bool reassemble(Stream& stream, uint64_t offset, Bytes bytes, bool fin);
    bool handshake(Stream& stream, int direction);
    bool process(int64_t timestampUs);
    bool stream(Stream& stream, uint64_t id, int direction);
    bool headers(Stream& stream, uint64_t id, int direction);
    Request* request(uint64_t key, int64_t timestampUs);
    bool settings(Bytes bytes, int direction);
    void end(uint64_t id, int direction, int64_t timestampUs, std::string_view note = {});
    bool retired(uint64_t id) const;
    void retire(uint64_t id);
    void fail(int64_t timestampUs, std::string_view note);
    HttpSpy& owner_;
    HttpExchange base_;
    Direction sides_[2];
    Protection earlyKeys_;
    std::optional<bool> earlyAccepted_;
    std::deque<Packet> queue_;
    std::map<uint64_t, Request> requests_;
    std::array<std::map<uint64_t, uint64_t>, 4> retired_;
    std::vector<std::pair<std::string, bool>> ids_;
    std::array<uint8_t, 32> random_{};
    uint32_t version_{}, cipher_{}, sequence_{};
    uint64_t generation_{};
    size_t queued_{};
    int64_t lastUs_{};
    bool haveClient_{}, offered_{}, selected_{}, done_{}, emitted_{}, failed_{}, opened_{}, counted_{};
};
}
