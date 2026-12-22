#include "Quic.h"

#include <algorithm>
#include <stdexcept>

namespace Cipherazzi
{
namespace QuicDetail
{
bool quicInteger(Bytes bytes, size_t& offset, uint64_t& value)
{
    if (offset >= bytes.size())
        return false;
    const size_t length = 1ULL << (bytes[offset] >> 6);
    if (length > bytes.size() - offset)
        return false;
    value = bytes[offset++] & 63;
    for (size_t i = 1; i < length; ++i)
        value = (value << 8) | bytes[offset++];
    return true;
}

void headerMask(BCRYPT_KEY_HANDLE key, const uint8_t* sample, uint8_t* mask)
{
    ULONG written{};
    if (BCryptEncrypt(key, const_cast<PUCHAR>(sample), SampleBytes, nullptr, nullptr, 0,
        mask, SampleBytes, &written, 0) < 0)
        throw std::runtime_error("QUIC header protection failed");
}

bool decodeNumber(Bytes packet, size_t offset, uint8_t first, Bytes mask, uint64_t expected,
    std::vector<uint8_t>& aad, uint64_t& number)
{
    const size_t length = (first & 3) + 1;
    aad.assign(packet.begin(), packet.begin() + offset + length);
    aad[0] = first;
    number = 0;
    for (size_t i = 0; i < length; ++i)
    {
        aad[offset + i] ^= mask[i + 1];
        number = (number << 8) | aad[offset + i];
    }

    // Reconstruct packet numbers independently per direction, including out-of-order packets.
    const uint64_t window = uint64_t{1} << (length * 8);
    number |= expected & ~(window - 1);
    if (number + window / 2 <= expected && number + window <= MaximumOffset)
        number += window;
    else if (number > expected + window / 2 && number >= window)
        number -= window;
    return number <= MaximumOffset;
}

bool readAck(Bytes bytes, size_t& offset, uint64_t type)
{
    auto read = [&](uint64_t& value) { return quicInteger(bytes, offset, value); };
    uint64_t largest, delay, ranges, length;
    if (!read(largest) || !read(delay) || !read(ranges) || !read(length) || ranges > 256 || length > largest)
        return false;
    auto lowest = largest - length;
    for (uint64_t i = 0; i < ranges; ++i)
    {
        uint64_t gap;
        if (!read(gap) || !read(length) || gap + 2 > lowest || length > lowest - gap - 2)
            return false;
        lowest -= gap + 2 + length;
    }
    uint64_t counter;
    return type != QuicFrame::AckEcn || (read(counter) && read(counter) && read(counter));
}
}
using namespace QuicDetail;

bool googleQuicHello(Bytes bytes, Observation& observation, Json& fields)
{
    // The original public header and Q046 long header carry different connection ID and packet number layouts.
    if (bytes.size() < 36)
        return false;
    const bool longHeader = (bytes[0] & 0xc0) == 0xc0;
    const auto version = be32(bytes, longHeader ? 1 : 9);
    constexpr size_t numberBytes[]{1, 2, 4, 6};
    size_t offset;
    if (longHeader)
    {
        if (version != 0x51303436 || bytes[5] != 0x50)
            return false;
        offset = 14 + (bytes[0] & 3) + 1;
    }
    else
    {
        if ((bytes[0] & 0xcb) != 0x09 || version < 0x51303334 || version > 0x51303433 ||
            bytes[12] < '0' || bytes[12] > '9')
            return false;
        offset = 13 + numberBytes[(bytes[0] >> 4) & 3];
    }

    // A server rejection can prompt another complete CHLO later in crypto stream 1.
    offset += 12;
    while (offset < bytes.size() && bytes[offset] == 0)
        ++offset;
    if (offset + 2 > bytes.size())
        return false;
    const auto flags = bytes[offset++];
    if ((flags & 0xc3) != 0x80 || bytes[offset++] != 1)
        return false;
    const size_t offsetCode = (flags >> 2) & 7;
    if (offsetCode)
    {
        // The three-bit length code represents zero or two through eight stream offset bytes.
        offset += offsetCode + 1;
        if (offset > bytes.size())
            return false;
    }
    auto hello = bytes.subspan(offset);
    if (flags & 0x20)
    {
        if (hello.size() < 2)
            return false;
        const size_t length = version < 0x51303339 ? little16(hello, 0) : be16(hello, 0);
        if (length > hello.size() - 2)
            return false;
        hello = hello.subspan(2, length);
    }
    if (hello.size() < 8 || be32(hello, 0) != 0x43484c4f || little16(hello, 6))
        return false;

    // Tag indexes use little-endian end offsets even on versions with big-endian frame lengths.
    const size_t count = little16(hello, 4);
    if (!count || count > 128 || 8 + count * 8 > hello.size())
        return false;
    const auto values = hello.subspan(8 + count * 8);
    size_t start = 0;
    uint32_t previous = 0;
    for (size_t entry = 8; entry < 8 + count * 8; entry += 8)
    {
        const auto tag = little32(hello, entry);
        const size_t end = little32(hello, entry + 4);
        if (tag <= previous || end < start || end > values.size())
            return false;
        previous = tag;
        const auto value = values.subspan(start, end - start);
        start = end;
        const auto name = be32(hello, entry);
        if (name == 0x534e4900) // SNI
        {
            if (value.empty() || value.size() > MaximumDnsNameLength ||
                std::ranges::any_of(value, [](uint8_t c) { return c < 0x21 || c > 0x7e; }))
                return false;
            observation.sni.assign(reinterpret_cast<const char*>(value.data()), value.size());
        }
        else if (name == 0x41454144 || name == 0x4b455853) // AEAD or KEXS
        {
            if (value.empty() || value.size() > 128 || value.size() % 4)
                return false;
            std::string offers;
            for (size_t i = 0; i < value.size(); i += 4)
            {
                if (i)
                    offers += ", ";
                const auto id = be32(value, i);
                offers += id == 0x41455347 ? "AESG" : id == 0x43433230 ? "CC20" :
                    id == 0x43323535 ? "C255" : id == 0x50323536 ? "P256" : hex32(id);
            }
            if (name == 0x41454144)
                observation.offeredCiphers = offers;
            fields[name == 0x41454144 ? "gquic_aead_offers" : "gquic_key_exchange_offers"] = offers;
        }
    }
    if (start != values.size())
        return false;
    fields["gquic_version"] = std::string(reinterpret_cast<const char*>(bytes.data() + (longHeader ? 1 : 9)), 4);
    fields["gquic_connection_id"] = hex(bytes.subspan(longHeader ? 6 : 1, 8));
    fields["gquic_client_hello"] = true;
    return true;
}

std::optional<QuicHeader> quicHeader(Bytes bytes)
{
    if (bytes.size() < 7 || !(bytes[0] & 0x80))
        return {};
    QuicHeader header;
    header.version = be32(bytes, 1);
    if (!isQuicVersion(header.version))
        return {};
    header.type = (bytes[0] >> 4) & 3;
    size_t offset = 6;
    const size_t destinationLength = bytes[5];
    if (destinationLength > QuicMaxConnectionIdLength || destinationLength >= bytes.size() - offset)
        return {};
    header.destinationId = bytes.subspan(offset, destinationLength);
    offset += destinationLength;
    const size_t sourceLength = bytes[offset++];
    if (sourceLength > QuicMaxConnectionIdLength || sourceLength > bytes.size() - offset)
        return {};
    header.sourceId = bytes.subspan(offset, sourceLength);
    offset += sourceLength;
    if (header.retry())
    {
        if (bytes.size() - offset <= 16)
            return {};
        header.packet = bytes;
        return header;
    }
    uint64_t length = 0;
    if (header.initial())
    {
        if (!quicInteger(bytes, offset, length) || length > bytes.size() - offset)
            return {};
        offset += static_cast<size_t>(length);
    }
    if (!quicInteger(bytes, offset, length) || length < MinimumProtectedBytes || length > bytes.size() - offset)
        return {};
    header.numberOffset = offset;
    header.packet = bytes.first(offset + static_cast<size_t>(length));
    return header;
}

using namespace QuicDetail;

QuicConnection::QuicConnection(Bytes destinationId, uint32_t version) :
    originalId_(destinationId.begin(), destinationId.end()), version_(version)
{
    derive(destinationId);
}

// Drafts 27–28 and 29–32 each share an Initial and Retry profile. Drafts 33–34 use the v1 profile.
static size_t initialProfile(uint32_t version)
{
    if (isQuicDraft(version) && version < 0xff000021)
        return version < 0xff00001d ? 2 : 3;
    return version == QuicVersion2 ? 1 : 0;
}

void QuicConnection::derive(Bytes destinationId)
{
    static constexpr uint8_t salts[][20]
    {
        {0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a},
        {0x0d,0xed,0xe3,0xde,0xf7,0x00,0xa6,0xdb,0x81,0x93,0x81,0xbe,0x6e,0x26,0x9d,0xcb,0xf9,0xbd,0x2e,0xd9},
        {0xc3,0xee,0xf7,0x12,0xc7,0x2e,0xbb,0x5a,0x11,0xa7,0xd2,0x43,0x2b,0xb4,0x63,0x65,0xbe,0xf9,0xf5,0x02},
        {0xaf,0xbf,0xec,0x28,0x99,0x93,0xd2,0x4c,0x9e,0x97,0x86,0xf1,0x9c,0x61,0x11,0xe0,0x43,0x90,0xa8,0x99}
    };
    const auto secret = TlsDetail::hmac(false, salts[initialProfile(version_)], destinationId);
    for (size_t side = 0; side < 2; ++side)
    {
        auto& direction = directions_[side];
        const auto initial = TlsDetail::expandLabel(false, secret, side == 0 ? "client in" : "server in", 32);
        const auto key = TlsDetail::expandLabel(false, initial, QuicDetail::label(version_, "key"), 16);
        const auto protection = TlsDetail::expandLabel(false, initial, QuicDetail::label(version_, "hp"), 16);
        const auto iv = TlsDetail::expandLabel(false, initial, QuicDetail::label(version_, "iv"), 12);
        std::copy_n(iv.begin(), direction.iv.size(), direction.iv.begin());
        direction.key = TlsDetail::makeKey(BCRYPT_AES_GCM_ALG_HANDLE, key,
            "QUIC Initial cipher initialization failed");
        direction.protection = TlsDetail::makeKey(BCRYPT_AES_ECB_ALG_HANDLE, protection,
            "QUIC header protection initialization failed");
    }
}

bool QuicConnection::retry(const QuicHeader& header)
{
    if (header.version != version_)
        return false;

    // Retry integrity binds the token and connection IDs to the original client destination ID.
    static constexpr uint8_t keys[][16]
    {
        {0xbe,0x0c,0x69,0x0b,0x9f,0x66,0x57,0x5a,0x1d,0x76,0x6b,0x54,0xe3,0x68,0xc8,0x4e},
        {0x8f,0xb4,0xb0,0x1b,0x56,0xac,0x48,0xe2,0x60,0xfb,0xcb,0xce,0xad,0x7c,0xcc,0x92},
        {0x4d,0x32,0xec,0xdb,0x2a,0x21,0x33,0xc8,0x41,0xe4,0x04,0x3d,0xf2,0x7d,0x44,0x30},
        {0xcc,0xce,0x18,0x7e,0xd0,0x9a,0x09,0xd0,0x57,0x28,0x15,0x5a,0x6c,0xb9,0x6b,0xe1}
    };
    static constexpr uint8_t nonces[][12]
    {
        {0x46,0x15,0x99,0xd3,0x5d,0x63,0x2b,0xf2,0x23,0x98,0x25,0xbb},
        {0xd8,0x69,0x69,0xbc,0x2d,0x7c,0x6d,0x99,0x90,0xef,0xb0,0x4a},
        {0x4d,0x16,0x11,0xd0,0x55,0x13,0xa5,0x52,0xc5,0x87,0xd5,0x75},
        {0xe5,0x49,0x30,0xf9,0x7f,0x21,0x36,0xf0,0x53,0x0a,0x8c,0x1c}
    };
    const size_t index = initialProfile(version_);
    auto key = TlsDetail::makeKey(BCRYPT_AES_GCM_ALG_HANDLE, keys[index], "QUIC Retry cipher initialization failed");
    std::vector<uint8_t> aad{static_cast<uint8_t>(originalId_.size())};
    aad.insert(aad.end(), originalId_.begin(), originalId_.end());
    aad.insert(aad.end(), header.packet.begin(), header.packet.end() - 16);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = const_cast<PUCHAR>(nonces[index]);
    info.cbNonce = 12;
    info.pbAuthData = aad.data();
    info.cbAuthData = static_cast<ULONG>(aad.size());
    info.pbTag = const_cast<PUCHAR>(header.packet.data() + header.packet.size() - 16);
    info.cbTag = 16;
    ULONG written = 0;
    uint8_t empty = 0;
    if (BCryptDecrypt(key.get(), &empty, 0, &info, nullptr, 0, &empty, 0, &written, 0) < 0)
        return false;
    if (retried_)
        return true;
    for (auto& direction : directions_)
    {
        direction.tls = {};
        direction.bytes.clear();
        direction.present.clear();
        direction.consumed = 0;
    }
    derive(header.sourceId);
    retried_ = true;
    return true;
}

bool QuicConnection::feed(const QuicHeader& header, bool client, const TlsStream::Sink& sink)
{
    auto& direction = directions_[client ? 0 : 1];
    const auto packet = header.packet;
    if (header.version != version_ || !header.initial() ||
        header.numberOffset + MinimumProtectedBytes > packet.size())
        return false;
    std::array<uint8_t, SampleBytes> mask{};
    ULONG written = 0;
    headerMask(direction.protection.get(), packet.data() + header.numberOffset + NumberBytes, mask.data());
    const auto first = static_cast<uint8_t>(packet[0] ^ (mask[0] & 15));
    if (first & 12)
        return false;
    std::vector<uint8_t> aad;
    uint64_t number;
    if (!decodeNumber(packet, header.numberOffset, first, mask, direction.expected, aad, number))
        return false;
    const auto payloadOffset = aad.size();
    auto nonce = direction.iv;
    TlsDetail::applySequence(nonce, number);
    const auto encrypted = packet.subspan(payloadOffset, packet.size() - payloadOffset - 16);
    std::vector<uint8_t> plain(encrypted.size());
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce.data();
    info.cbNonce = static_cast<ULONG>(nonce.size());
    info.pbAuthData = aad.data();
    info.cbAuthData = static_cast<ULONG>(aad.size());
    info.pbTag = const_cast<PUCHAR>(packet.data() + packet.size() - 16);
    info.cbTag = 16;
    if (BCryptDecrypt(direction.key.get(), const_cast<PUCHAR>(encrypted.data()),
        static_cast<ULONG>(encrypted.size()), &info, nullptr, 0, plain.data(), static_cast<ULONG>(plain.size()),
        &written, 0) < 0)
        return false;
    direction.expected = std::max(direction.expected, number + 1);
    return frames(plain, direction, sink);
}

bool QuicConnection::frames(Bytes bytes, Direction& direction, const TlsStream::Sink& sink)
{
    using namespace QuicFrame;
    size_t offset = 0, frames = 0;
    while (offset < bytes.size())
    {
        uint64_t type = 0, a = 0, b = 0, c = 0;
        if (++frames > MaximumFramesPerPacket || !quicInteger(bytes, offset, type))
            return false;
        if (isProbeOrPadding(type))
            continue;
        if (isAck(type))
        {
            if (!QuicDetail::readAck(bytes, offset, type))
                return false;
        }
        else if (type == CryptoData)
        {
            if (!quicInteger(bytes, offset, a) || !quicInteger(bytes, offset, b) || b > bytes.size() - offset)
                return false;
            if (a > TlsMaximumHandshakeBufferBytes || b > TlsMaximumHandshakeBufferBytes - a)
            {
                limited_ = true;
                return false;
            }

            // Keep bounded CRYPTO offsets and reject overlapping fragments with different bytes.
            const size_t end = static_cast<size_t>(a + b);
            if (direction.bytes.size() < end)
            {
                direction.bytes.resize(end);
                direction.present.resize(end);
            }
            if (!placeFragment(direction.bytes, direction.present, static_cast<size_t>(a),
                bytes.subspan(offset, static_cast<size_t>(b))))
                return false;
            offset += static_cast<size_t>(b);
            size_t contiguous = direction.consumed;
            while (contiguous < direction.present.size() && direction.present[contiguous])
                ++contiguous;
            if (contiguous > direction.consumed && !direction.tls.feedHandshake(
                Bytes(direction.bytes).subspan(direction.consumed, contiguous - direction.consumed), sink))
            {
                limited_ = direction.tls.limited();
                return false;
            }
            direction.consumed = contiguous;
        }
        else if (type == TransportClose)
        {
            if (!quicInteger(bytes, offset, a) || !quicInteger(bytes, offset, b) ||
                !quicInteger(bytes, offset, c) || c > bytes.size() - offset)
                return false;
            offset += static_cast<size_t>(c);
            closed_ = true;
            closeError_ = a;
        }
        else
            return false;
    }
    return true;
}

size_t QuicConnection::memory() const
{
    size_t result = sizeof(*this) + originalId_.capacity() + 8192;
    for (const auto& direction : directions_)
        result += direction.bytes.capacity() + direction.present.capacity() + direction.tls.memory();
    return result;
}
}
