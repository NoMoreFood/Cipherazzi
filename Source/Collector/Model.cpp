#include "Model.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <algorithm>
#include <bit>
#include <chrono>
#include <format>

namespace Cipherazzi
{
size_t Owner::memory() const
{
    return sizeof(*this) + name.capacity() + path.capacity() + evidence.capacity() +
        account.capacity() + accountDomain.capacity() + accountSid.capacity() + serviceName.capacity();
}

size_t EndpointEvent::memory() const
{
    size_t bytes = sizeof(*this) + (report ? report->memory() : 0);
    for (const auto* value : {&id, &provider, &kind, &result, &peer, &protocol, &cipher, &certificateId, &detail})
        bytes += value->capacity() + 1;
    return bytes;
}

std::string Endpoint::text() const
{
    // Link-layer observations have no IP endpoints.
    if (!family)
        return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            address[0], address[1], address[2], address[3], address[4], address[5]);
    char buffer[INET6_ADDRSTRLEN]{};
    InetNtopA(family == 4 ? AF_INET : AF_INET6, address.data(), buffer, sizeof(buffer));
    return buffer;
}

FlowKey FlowKey::make(Endpoint source, Endpoint destination)
{
    return source < destination ? FlowKey{source, destination} : FlowKey{destination, source};
}

size_t FlowHash::operator()(const FlowKey& key) const noexcept
{
    // Mix only initialized address fields so hashing does not depend on padding.
    uint64_t hash = Fnv1a64OffsetBasis;
    for (const auto* endpoint : {&key.a, &key.b})
    {
        const Bytes address = endpoint->address;
        for (const auto byte : endpoint->family == 4 ? address.first(4) : address)
            hash = (hash ^ byte) * Fnv1a64Prime;
        hash = (hash ^ endpoint->port) * Fnv1a64Prime;
        hash = (hash ^ endpoint->family) * Fnv1a64Prime;
    }
    return static_cast<size_t>(hash);
}

// Reflected CRC-32 lookup for the Castagnoli and IEEE polynomials.
static constexpr std::array<uint32_t, 256> crcTable(uint32_t polynomial)
{
    std::array<uint32_t, 256> result{};
    for (uint32_t index = 0; index < result.size(); ++index)
    {
        auto value = index;
        for (int bit = 0; bit < 8; ++bit)
            value = (value >> 1) ^ ((value & 1) ? polynomial : 0);
        result[index] = value;
    }
    return result;
}

static uint32_t crcUpdate(const std::array<uint32_t, 256>& table, uint32_t value, Bytes bytes)
{
    for (const auto byte : bytes)
        value = table[(value ^ byte) & 255] ^ (value >> 8);
    return value;
}

uint32_t crc32c(Bytes bytes)
{
    static constexpr auto table = crcTable(0x82f63b78u);
    return ~crcUpdate(table, 0xffffffffu, bytes);
}

uint32_t crc32Update(uint32_t value, Bytes bytes)
{
    static constexpr auto table = crcTable(0xedb88320u);
    return crcUpdate(table, value, bytes);
}

uint16_t be16(Bytes bytes, size_t offset)
{
    return static_cast<uint16_t>((bytes[offset] << 8) | bytes[offset + 1]);
}

uint32_t be24(Bytes bytes, size_t offset)
{
    return (static_cast<uint32_t>(bytes[offset]) << 16) | be16(bytes, offset + 1);
}

uint32_t be32(Bytes bytes, size_t offset)
{
    return (static_cast<uint32_t>(be16(bytes, offset)) << 16) | be16(bytes, offset + 2);
}

uint16_t little16(Bytes bytes, size_t offset)
{
    return static_cast<uint16_t>(bytes[offset] | (bytes[offset + 1] << 8));
}

uint32_t little32(Bytes bytes, size_t offset)
{
    return little16(bytes, offset) | (static_cast<uint32_t>(little16(bytes, offset + 2)) << 16);
}

uint64_t little64(Bytes bytes, size_t offset)
{
    return little32(bytes, offset) | (static_cast<uint64_t>(little32(bytes, offset + 4)) << 32);
}

std::optional<uint16_t> stripEthernet(Bytes& frame, std::array<uint16_t, 2>* vlans)
{
    if (frame.size() < EthernetHeaderBytes)
        return {};
    auto type = be16(frame, EthernetHeaderBytes - 2);
    frame = frame.subspan(EthernetHeaderBytes);
    for (size_t tag = 0; tag < 2 && (type == EtherTypeVlan || type == EtherTypeQinQ); ++tag)
    {
        if (frame.size() < VlanTagBytes)
            return {};
        if (vlans)
            (*vlans)[tag] = be16(frame, 0) & 0x0fff;
        type = be16(frame, 2);
        frame = frame.subspan(VlanTagBytes);
    }
    return type;
}

std::optional<size_t> placeFragment(std::vector<uint8_t>& bytes, std::vector<uint8_t>& present, size_t offset,
    Bytes fragment)
{
    size_t added = 0;
    for (size_t index = 0; index < fragment.size(); ++index)
    {
        const auto position = offset + index;
        if (present[position] && bytes[position] != fragment[index])
            return {};
        added += !present[position];
        present[position] = 1;
        bytes[position] = fragment[index];
    }
    return added;
}

// Formats "0x" and at least the given number of uppercase digits; identifiers are listed for every hello.
static std::string prefixedHex(uint32_t value, int minimum)
{
    constexpr char symbols[] = "0123456789ABCDEF";
    const int digits = std::max(minimum, (std::bit_width(value) + 3) / 4);
    std::string result(static_cast<size_t>(digits) + 2, '0');
    result[1] = 'x';
    for (int index = digits + 1; index >= 2; --index, value >>= 4)
        result[index] = symbols[value & 15];
    return result;
}

std::string hex16(uint16_t value) { return prefixedHex(value, 4); }
std::string hex24(uint32_t value) { return prefixedHex(value, 6); }
std::string hex32(uint32_t value) { return prefixedHex(value, 8); }

std::string hex(Bytes bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const auto byte : bytes)
    {
        result += digits[byte >> 4];
        result += digits[byte & 15];
    }
    return result;
}

bool unhex(std::string_view text, std::vector<uint8_t>& out)
{
    if (text.empty() || text.size() % 2 != 0)
        return false;
    auto digit = [](char c)
    {
        return c >= '0' && c <= '9' ? c - '0' :
            c >= 'a' && c <= 'f' ? c - 'a' + 10 :
            c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    };
    out.resize(text.size() / 2);
    for (size_t i = 0; i < out.size(); ++i)
    {
        const auto high = digit(text[i * 2]), low = digit(text[i * 2 + 1]);
        if (high < 0 || low < 0)
            return false;
        out[i] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

std::string versionName(uint16_t version)
{
    switch (version)
    {
    case 0: return "";
    case Ssl20Version: return "SSL 2.0";
    case Ssl30Version: return "SSL 3.0";
    case Tls10Version: return "TLS 1.0";
    case Tls11Version: return "TLS 1.1";
    case Tls12Version: return "TLS 1.2";
    case Tls13Version: return "TLS 1.3";
    case Dtls10Version: return "DTLS 1.0";
    case Dtls12Version: return "DTLS 1.2";
    case Dtls13Version: return "DTLS 1.3";
    default: return hex16(version);
    }
}

std::string utf8(std::wstring_view value)
{
    if (value.empty())
        return {};
    const auto size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        result.data(), size, nullptr, nullptr);
    return result;
}

int64_t filetimeUs(uint64_t ticks)
{
    constexpr uint64_t TicksPerMicrosecond = FileTimeTicksPerSecond / MicrosecondsPerSecond;
    return ticks > FileTimeEpochOffsetTicks ?
        static_cast<int64_t>((ticks - FileTimeEpochOffsetTicks) / TicksPerMicrosecond) : 0;
}

int64_t filetimeUs(const FILETIME& value)
{
    return filetimeUs((static_cast<uint64_t>(value.dwHighDateTime) << 32) | value.dwLowDateTime);
}

int64_t nowUs()
{
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
}
