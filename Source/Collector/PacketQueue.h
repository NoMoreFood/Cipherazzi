#pragma once

#include "Engine.h"
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>

namespace Cipherazzi
{
class PacketQueue
{
public:
    struct Packet
    {
        int64_t timestamp;
        PacketKind kind;
        Bytes bytes;
        PacketOrigin origin;
        int64_t ownershipUntilUs{};
    };

    static constexpr size_t DefaultPackets = 65536;
    static constexpr size_t DefaultBytes = 32 * 1024 * 1024;

    explicit PacketQueue(size_t packets = DefaultPackets, size_t bytes = DefaultBytes,
        size_t maximumPacket = PacketMonitorCaptureLimit) :
        capacity_(packets), byteCapacity_(bytes), maximumPacket_(maximumPacket),
        slots_(std::make_unique_for_overwrite<Slot[]>(packets)),
        bytes_(std::make_unique_for_overwrite<uint8_t[]>(bytes))
    {
        if (!packets || !maximumPacket || maximumPacket > bytes / 2)
            throw std::invalid_argument("Packet queue requires positive slots and at least two maximum-size packets");
    }

    bool push(Bytes packet, PacketKind kind, int64_t timestamp,
        PacketOrigin origin = PacketOrigin::PacketMonitor, int64_t ownershipUntilUs = 0) noexcept
    {
        // Callbacks copy into preallocated storage without waiting for the consumer to free space.
        if (packet.size() > maximumPacket_)
            return false;
        {
            std::lock_guard lock(producer_);
            const auto head = head_.load(std::memory_order_relaxed);
            const auto remaining = byteCapacity_ - byteHead_ % byteCapacity_;
            const auto padding = remaining < packet.size() ? remaining : 0;
            const auto required = padding + packet.size();
            if (head - tail_.load(std::memory_order_acquire) >= capacity_ ||
                byteHead_ - byteTail_.load(std::memory_order_acquire) + required > byteCapacity_)
                return false;
            const auto offset = byteHead_ + padding;
            slots_[head % capacity_] = {timestamp, offset, packet.size(), kind, origin, ownershipUntilUs};
            std::memcpy(bytes_.get() + offset % byteCapacity_, packet.data(), packet.size());
            byteHead_ += required;
            head_.store(head + 1, std::memory_order_release);
            if (waiting_)
            {
                waiting_ = false;
                available_.notify_one();
            }
        }
        return true;
    }

    std::optional<Packet> take(std::chrono::milliseconds timeout)
    {
        const auto tail = tail_.load(std::memory_order_relaxed);
        if (tail == head_.load(std::memory_order_acquire))
        {
            // Sleep only when the queue is empty. The producer lock closes the check-to-sleep race.
            std::unique_lock lock(producer_);
            waiting_ = true;
            available_.wait_for(lock, timeout, [&] { return wakeRequested_ || tail != head_.load(); });
            waiting_ = false;
            wakeRequested_ = false;
            if (tail == head_.load(std::memory_order_relaxed))
                return {};
        }
        const auto& slot = slots_[tail % capacity_];
        return Packet{slot.timestamp, slot.kind,
            Bytes(bytes_.get() + slot.offset % byteCapacity_, slot.size), slot.origin, slot.ownershipUntilUs};
    }

    void release() noexcept
    {
        // The single consumer releases the view only after parsing its bytes.
        const auto tail = tail_.load(std::memory_order_relaxed);
        const auto& slot = slots_[tail % capacity_];
        byteTail_.store(slot.offset + slot.size, std::memory_order_release);
        tail_.store(tail + 1, std::memory_order_release);
    }

    void wake()
    {
        std::lock_guard lock(producer_);
        wakeRequested_ = true;
        available_.notify_one();
    }

private:
    struct Slot
    {
        int64_t timestamp;
        size_t offset;
        size_t size;
        PacketKind kind;
        PacketOrigin origin;
        int64_t ownershipUntilUs;
    };
    size_t capacity_;
    size_t byteCapacity_;
    size_t maximumPacket_;
    std::unique_ptr<Slot[]> slots_;
    std::unique_ptr<uint8_t[]> bytes_;
    std::mutex producer_;
    std::condition_variable available_;
    bool waiting_{}, wakeRequested_{};
    std::atomic<size_t> head_{};
    size_t byteHead_{};
    std::array<uint8_t, 64> padding_{};
    std::atomic<size_t> tail_{};
    std::atomic<size_t> byteTail_{};
};
}
