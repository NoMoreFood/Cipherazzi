#pragma once

#include "Json.h"
#include "Tls.h"
#include "TlsDecrypt.h"
#include <optional>

namespace Cipherazzi
{
namespace QuicFrame
{
inline constexpr size_t MaximumFramesPerPacket = 8192;
inline constexpr uint64_t Padding = 0, Ping = 1, Ack = 2, AckEcn = 3, CryptoData = 6, TransportClose = 0x1c;
inline constexpr uint64_t StreamFirst = 8, StreamLast = 15, HasOffset = 4, HasLength = 2, Fin = 1;
inline constexpr uint64_t ResetStream = 4, StopSending = 5, NewToken = 7;
inline constexpr uint64_t PathChallenge = 0x1a, PathResponse = 0x1b, ApplicationClose = 0x1d, HandshakeDone = 0x1e;
inline constexpr uint64_t NewConnectionId = 0x18, RetireConnectionId = 0x19, Datagram = 0x30, DatagramWithLength = 0x31;
inline constexpr uint64_t MaxData = 0x10, MaxStreamData = 0x11, MaxStreamsBidi = 0x12, MaxStreamsUni = 0x13;
inline constexpr uint64_t DataBlocked = 0x14, StreamDataBlocked = 0x15;
inline constexpr uint64_t StreamsBlockedBidi = 0x16, StreamsBlockedUni = 0x17;
constexpr bool isAck(uint64_t type) { return type == Ack || type == AckEcn; }
constexpr bool isProbeOrPadding(uint64_t type) { return type == Ping || type == Padding; }
}

namespace QuicDetail
{
inline std::string label(uint32_t version, std::string_view purpose)
{
    std::string result = version == QuicVersion2 ? "quicv2 " : "quic ";
    return result.append(purpose);
}
[[nodiscard]] bool quicInteger(Bytes bytes, size_t& offset, uint64_t& value);
inline constexpr uint64_t MaximumOffset = (uint64_t{1} << 62) - 1;
inline constexpr size_t NumberBytes = 4, SampleBytes = 16;
inline constexpr size_t MinimumProtectedBytes = NumberBytes + SampleBytes;
void headerMask(BCRYPT_KEY_HANDLE key, const uint8_t* sample, uint8_t* mask);
[[nodiscard]] bool decodeNumber(Bytes packet, size_t offset, uint8_t first, Bytes mask, uint64_t expected,
    std::vector<uint8_t>& aad, uint64_t& number);
[[nodiscard]] bool readAck(Bytes bytes, size_t& offset, uint64_t type);
}

struct QuicHeader
{
    uint32_t version{};
    uint8_t type{};
    Bytes destinationId, sourceId, packet;
    size_t numberOffset{};
    bool initial() const { return type == (version == QuicVersion2 ? 1 : 0); }
    bool handshake() const { return type == (version == QuicVersion2 ? 3 : 2); }
    bool retry() const { return type == (version == QuicVersion2 ? 0 : 3); }
};

[[nodiscard]] std::optional<QuicHeader> quicHeader(Bytes bytes);
[[nodiscard]] bool googleQuicHello(Bytes bytes, Observation& observation, Json& fields);

class QuicConnection
{
public:
    QuicConnection(Bytes destinationId, uint32_t version);
    [[nodiscard]] bool feed(const QuicHeader& header, bool client, const TlsStream::Sink& sink);
    [[nodiscard]] bool retry(const QuicHeader& header);
    size_t memory() const;
    bool limited() const { return limited_; }
    bool closed() const { return closed_; }
    uint64_t closeError() const { return closeError_; }

private:
    struct Direction
    {
        TlsDetail::Key key, protection;
        std::array<uint8_t, 12> iv{};
        uint64_t expected{};
        TlsStream tls;
        std::vector<uint8_t> bytes, present;
        size_t consumed{};
    };
    void derive(Bytes destinationId);
    [[nodiscard]] bool frames(Bytes bytes, Direction& direction, const TlsStream::Sink& sink);
    Direction directions_[2];
    std::vector<uint8_t> originalId_;
    uint32_t version_{};
    bool retried_{}, limited_{}, closed_{};
    uint64_t closeError_{};
};
}
