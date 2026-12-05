#pragma once

#include "Model.h"
#include <deque>
#include <functional>

namespace Cipherazzi
{
inline constexpr size_t MaximumFieldSectionBytes = 262144, MaximumFieldCount = 512;
namespace HpackDetail
{
inline constexpr size_t EntryOverhead = 32;
inline size_t entrySize(const std::pair<std::string, std::string>& field)
{
    return field.first.size() + field.second.size() + EntryOverhead;
}

// Distinguish a split instruction from an overflowing integer before changing table state.
template<unsigned Bits, class UInt>
int prefixedInteger(Bytes& input, unsigned prefix, UInt& value)
{
    if (input.empty())
        return 0;
    const UInt mask = (UInt{1} << prefix) - 1;
    value = input.front() & mask;
    input = input.subspan(1);
    if (value < mask)
        return 1;
    constexpr UInt maximum = static_cast<UInt>((uint64_t{1} << Bits) - 1);
    for (unsigned shift = 0; shift < Bits; shift += 7)
    {
        if (input.empty())
            return 0;
        const auto byte = input.front();
        input = input.subspan(1);
        const UInt part = byte & 127;
        if (part > ((maximum - value) >> shift))
            return -1;
        value += part << shift;
        if (!(byte & 128))
            return 1;
    }
    return -1;
}

[[nodiscard]] bool decodeString(Bytes bytes, bool huffman, std::string& output, size_t maximum, bool& limited);
}

// Each HTTP/2 direction owns its compression table across complete header blocks.
class HpackDecoder
{
public:
    using Sink = std::function<bool(std::string_view, std::string_view)>;
    bool setTableLimit(size_t size);
    bool decode(Bytes block, const Sink& sink, size_t maximumFields = 256, size_t maximumBytes = 65536);
    size_t memory() const { return memory_ + 512; }
    bool limited() const { return limited_; }

private:
    using Field = std::pair<std::string, std::string>;
    [[nodiscard]] bool lookup(uint32_t index, std::string_view& name, std::string_view& value) const;
    [[nodiscard]] bool string(Bytes& input, std::string& output, size_t maximum);
    void evict(size_t maximum);
    [[nodiscard]] bool add(Field field);
    static size_t allocation(const Field& field);
    static constexpr size_t MaximumMemory = MaximumFieldSectionBytes;
    std::deque<Field> table_;
    size_t tableBytes_{}, memory_{}, capacity_{4096}, limit_{4096};
    std::optional<size_t> requiredSize_;
    bool limited_{};
};
}
