#pragma once

#include "Hpack.h"

namespace Cipherazzi
{
// One encoder's table, shared by its request streams and encoder instructions.
class QpackDecoder
{
public:
    using Field = std::pair<std::string, std::string>;
    enum class Result { Invalid, Blocked, Complete };
    [[nodiscard]] bool configure(uint64_t capacity);
    [[nodiscard]] bool feed(Bytes bytes, const std::function<bool()>& inserted = {});
    [[nodiscard]] Result decode(Bytes block, std::vector<Field>& fields, std::optional<uint64_t>& required);
    size_t memory() const;

private:
    [[nodiscard]] bool lookup(bool fixed, uint64_t index, Field& field) const;
    void evict(size_t capacity);
    std::deque<Field> table_;
    std::vector<uint8_t> pending_;
    uint64_t inserts_{};
    size_t maximum_{}, capacity_{}, size_{};
};
}
