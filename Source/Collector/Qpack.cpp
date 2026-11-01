#include "Qpack.h"

#include <algorithm>

namespace Cipherazzi
{
namespace QpackDetail
{
constexpr size_t Limit = 262144;
// Fixed field names and values from RFC 9204, Appendix A.
constexpr std::pair<std::string_view, std::string_view> StaticTable[]{
    {":authority", ""}, {":path", "/"}, {"age", "0"}, {"content-disposition", ""},
    {"content-length", "0"}, {"cookie", ""}, {"date", ""}, {"etag", ""}, {"if-modified-since", ""},
    {"if-none-match", ""}, {"last-modified", ""}, {"link", ""}, {"location", ""}, {"referer", ""},
    {"set-cookie", ""}, {":method", "CONNECT"}, {":method", "DELETE"}, {":method", "GET"},
    {":method", "HEAD"}, {":method", "OPTIONS"}, {":method", "POST"}, {":method", "PUT"},
    {":scheme", "http"}, {":scheme", "https"}, {":status", "103"}, {":status", "200"},
    {":status", "304"}, {":status", "404"}, {":status", "503"}, {"accept", "*/*"},
    {"accept", "application/dns-message"}, {"accept-encoding", "gzip, deflate, br"},
    {"accept-ranges", "bytes"}, {"access-control-allow-headers", "cache-control"},
    {"access-control-allow-headers", "content-type"}, {"access-control-allow-origin", "*"},
    {"cache-control", "max-age=0"}, {"cache-control", "max-age=2592000"},
    {"cache-control", "max-age=604800"}, {"cache-control", "no-cache"}, {"cache-control", "no-store"},
    {"cache-control", "public, max-age=31536000"}, {"content-encoding", "br"}, {"content-encoding", "gzip"},
    {"content-type", "application/dns-message"}, {"content-type", "application/javascript"},
    {"content-type", "application/json"}, {"content-type", "application/x-www-form-urlencoded"},
    {"content-type", "image/gif"}, {"content-type", "image/jpeg"}, {"content-type", "image/png"},
    {"content-type", "text/css"}, {"content-type", "text/html; charset=utf-8"}, {"content-type", "text/plain"},
    {"content-type", "text/plain;charset=utf-8"}, {"range", "bytes=0-"},
    {"strict-transport-security", "max-age=31536000"},
    {"strict-transport-security", "max-age=31536000; includesubdomains"},
    {"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
    {"vary", "accept-encoding"}, {"vary", "origin"}, {"x-content-type-options", "nosniff"},
    {"x-xss-protection", "1; mode=block"}, {":status", "100"}, {":status", "204"}, {":status", "206"},
    {":status", "302"}, {":status", "400"}, {":status", "403"}, {":status", "421"}, {":status", "425"},
    {":status", "500"}, {"accept-language", ""}, {"access-control-allow-credentials", "FALSE"},
    {"access-control-allow-credentials", "TRUE"}, {"access-control-allow-headers", "*"},
    {"access-control-allow-methods", "get"}, {"access-control-allow-methods", "get, post, options"},
    {"access-control-allow-methods", "options"}, {"access-control-expose-headers", "content-length"},
    {"access-control-request-headers", "content-type"}, {"access-control-request-method", "get"},
    {"access-control-request-method", "post"}, {"alt-svc", "clear"}, {"authorization", ""},
    {"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"}, {"early-data", "1"},
    {"expect-ct", ""}, {"forwarded", ""}, {"if-range", ""}, {"origin", ""}, {"purpose", "prefetch"},
    {"server", ""}, {"timing-allow-origin", "*"}, {"upgrade-insecure-requests", "1"}, {"user-agent", ""},
    {"x-forwarded-for", ""}, {"x-frame-options", "deny"}, {"x-frame-options", "sameorigin"}
};

// Distinguish a split instruction from an overflowing integer before changing table state.
int integer(Bytes& input, unsigned prefix, uint64_t& value)
{
    if (input.empty())
        return 0;
    const uint64_t mask = (uint64_t{1} << prefix) - 1;
    value = input[0] & mask;
    input = input.subspan(1);
    if (value < mask)
        return 1;
    for (unsigned shift = 0; shift <= 56; shift += 7)
    {
        if (input.empty())
            return 0;
        const auto byte = input[0];
        input = input.subspan(1);
        const uint64_t part = byte & 127;
        if (part > (((uint64_t{1} << 62) - 1 - value) >> shift))
            return -1;
        value += part << shift;
        if (!(byte & 128))
            return 1;
    }
    return -1;
}

int literal(Bytes& input, unsigned prefix, std::string& value)
{
    if (input.empty())
        return 0;
    const bool huffman = (input[0] & (1u << prefix)) != 0;
    uint64_t length{};
    const int result = integer(input, prefix, length);
    if (result != 1)
        return result;
    if (length > Limit)
        return -1;
    if (length > input.size())
        return 0;
    bool limited = false;
    value.clear();
    if (!HpackDetail::decodeString(input.first(static_cast<size_t>(length)), huffman, value, Limit, limited))
        return -1;
    input = input.subspan(static_cast<size_t>(length));
    return 1;
}
}
using namespace QpackDetail;

bool QpackDecoder::configure(uint64_t capacity)
{
    if (capacity > Limit || capacity < capacity_)
        return false;
    maximum_ = static_cast<size_t>(capacity);
    return true;
}

bool QpackDecoder::lookup(bool fixed, uint64_t index, Field& field) const
{
    if (fixed)
    {
        if (index >= std::size(StaticTable))
            return false;
        field = StaticTable[index];
        return true;
    }
    if (index >= inserts_ || inserts_ - index > table_.size())
        return false;
    field = table_[static_cast<size_t>(inserts_ - index - 1)];
    return true;
}

void QpackDecoder::evict(size_t capacity)
{
    while (size_ > capacity)
    {
        size_ -= table_.back().first.size() + table_.back().second.size() + 32;
        table_.pop_back();
    }
}

bool QpackDecoder::feed(Bytes bytes, const std::function<bool()>& inserted)
{
    if (bytes.size() > Limit - pending_.size())
        return false;
    pending_.insert(pending_.end(), bytes.begin(), bytes.end());
    Bytes input(pending_);
    size_t consumed = 0;
    while (!input.empty())
    {
        const auto type = input[0];
        uint64_t index{};
        Field field;
        int result;
        if (type & 128)
        {
            result = integer(input, 6, index);
            if (result == 1 && !lookup((type & 64) != 0, type & 64 ? index : inserts_ - index - 1, field))
                return false;
            if (result == 1)
                result = literal(input, 7, field.second);
        }
        else if (type & 64)
        {
            result = literal(input, 5, field.first);
            if (result == 1)
                result = literal(input, 7, field.second);
        }
        else
        {
            result = integer(input, 5, index);
            if (result == 1 && !(type & 32) && !lookup(false, inserts_ - index - 1, field))
                return false;
        }
        if (result < 0)
            return false;
        if (!result)
            break;
        if ((type & 0xe0) == 0x20)
        {
            if (index > maximum_)
                return false;
            capacity_ = static_cast<size_t>(index);
            evict(capacity_);
        }
        else
        {
            const size_t size = field.first.size() + field.second.size() + 32;
            if (size > capacity_ || inserts_ == (uint64_t{1} << 62) - 1)
                return false;
            evict(capacity_ - size);
            table_.push_front(std::move(field));
            size_ += size;
            ++inserts_;
            if (inserted && !inserted())
                return false;
        }
        consumed = pending_.size() - input.size();
    }
    pending_.erase(pending_.begin(), pending_.begin() + consumed);
    return true;
}

QpackDecoder::Result QpackDecoder::decode(Bytes block, std::vector<Field>& fields,
    std::optional<uint64_t>& required)
{
    uint64_t encoded{}, delta{};
    if (integer(block, 8, encoded) != 1 || block.empty())
        return Result::Invalid;
    const bool negative = (block[0] & 128) != 0;
    if (integer(block, 7, delta) != 1)
        return Result::Invalid;

    // Save the unwrapped insert count while blocked; later inserts must not change its interpretation.
    if (!required)
    {
        uint64_t count = 0;
        if (encoded)
        {
            const auto entries = maximum_ / 32;
            const auto range = 2 * entries;
            if (!range || encoded > range)
                return Result::Invalid;
            const auto maximum = inserts_ + entries;
            count = maximum / range * range + encoded - 1;
            if (count > maximum)
            {
                if (count <= range)
                    return Result::Invalid;
                count -= range;
            }
            if (!count)
                return Result::Invalid;
        }
        required = count;
    }
    if (negative && delta >= *required)
        return Result::Invalid;
    if (*required > inserts_)
        return Result::Blocked;
    const auto base = negative ? *required - delta - 1 : *required + delta;
    size_t total = 0;
    uint64_t referenced = 0;
    fields.clear();
    while (!block.empty())
    {
        const auto type = block[0];
        const bool indexed = (type & 128) || (type & 0xf0) == 0x10;
        const bool fixed = (type & 128) ? (type & 64) != 0 : (type & 0xc0) == 0x40 && (type & 16);
        const bool post = (type & 0xe0) == 0;
        Field field;
        if ((type & 0xe0) == 0x20)
        {
            if (literal(block, 3, field.first) != 1)
                return Result::Invalid;
        }
        else
        {
            uint64_t index{};
            if (integer(block, type & 128 ? 6 : (type & 0xf0) == 0 ? 3 : 4, index) != 1)
                return Result::Invalid;
            if (!fixed)
            {
                if (!post && index >= base)
                    return Result::Invalid;
                index = post ? base + index : base - index - 1;
                if (index >= *required)
                    return Result::Invalid;
                referenced = std::max(referenced, index + 1);
            }
            if (!lookup(fixed, index, field))
                return Result::Invalid;
        }
        if (!indexed && literal(block, 7, field.second) != 1)
            return Result::Invalid;
        total += field.first.size() + field.second.size();
        if (total > Limit || fields.size() >= 512)
            return Result::Invalid;
        fields.push_back(std::move(field));
    }
    return referenced == *required ? Result::Complete : Result::Invalid;
}

size_t QpackDecoder::memory() const
{
    size_t result = sizeof(*this) + pending_.capacity() + 512;
    for (const auto& [name, value] : table_)
        result += sizeof(Field) + name.capacity() + value.capacity() + 32;
    return result;
}
}
