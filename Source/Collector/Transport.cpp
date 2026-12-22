#include "Engine.h"
#include "Auth.h"

#include <algorithm>
#include <bit>

namespace Cipherazzi
{
std::optional<TransportPacket> decodePacket(Bytes packet, PacketKind kind, Counters& counters, PacketOrigin origin)
{
    const bool captureLimit = origin == PacketOrigin::PacketMonitor && packet.size() >= PacketMonitorCaptureLimit;

    // Strip link headers without trusting lengths supplied by the capture source.
    if (kind == PacketKind::Ethernet)
    {
        const auto type = stripEthernet(packet);
        if (!type || (*type != EtherTypeIpv4 && *type != EtherTypeIpv6))
        {
            ++(type ? counters.unsupported : counters.malformed);
            return {};
        }
    }
    else if (kind != PacketKind::Ip)
    {
        ++counters.unsupported;
        return {};
    }
    if (packet.empty())
    {
        ++counters.malformed;
        return {};
    }

    TransportPacket result;
    result.loopback = origin == PacketOrigin::Loopback;
    size_t offset = 0;
    size_t total = 0;
    uint8_t protocol = 0;
    bool offloadLength = false;

    // Both IP families use the same authentication header and capture bounds.
    auto readAuthenticationHeader = [&]
    {
        const auto available = std::min(total, packet.size());
        if (offset + 12 > available)
            return false;
        const size_t length = (packet[offset + 1] + 2ULL) * 4;
        if (length < 12 || offset + length > available || packet[offset + 2] || packet[offset + 3] ||
            !be32(packet, offset + 4))
            return false;
        result.ipsecProtocol = IpProtocolAh;
        result.ipsecSpi = be32(packet, offset + 4);
        result.ipsecSequence = be32(packet, offset + 8);
        protocol = packet[offset];
        offset += length;
        return true;
    };

    // Packet Monitor can expose TCP buffers before the NIC fills in the IPv4 total or IPv6 payload length.
    auto packetLength = [&](uint16_t declared, size_t prefix)
    {
        if (!declared && protocol == IpProtocolTcp && (origin == PacketOrigin::PacketMonitor ||
            (origin == PacketOrigin::PacketMonitorExport && packet.size() - prefix <= UINT16_MAX)))
        {
            offloadLength = true;
            return packet.size();
        }
        return prefix + declared;
    };

    const auto family = packet[0] >> 4;
    if (family == 4 && packet.size() >= Ipv4MinimumBytes)
    {
        protocol = packet[9];
        offset = ipv4HeaderBytes(packet[0]);
        total = packetLength(be16(packet, 2), 0);
        if (offset < Ipv4MinimumBytes || offset > packet.size() || total < offset)
        {
            ++counters.malformed;
            return {};
        }
        if (be16(packet, 6) & Ipv4FragmentMask)
        {
            ++counters.fragments;
            return {};
        }
        std::copy_n(packet.begin() + 12, 4, result.source.address.begin());
        std::copy_n(packet.begin() + 16, 4, result.destination.address.begin());
    }
    else if (family == 6 && packet.size() >= Ipv6HeaderBytes)
    {
        result.source.family = result.destination.family = 6;
        std::copy_n(packet.begin() + 8, 16, result.source.address.begin());
        std::copy_n(packet.begin() + 24, 16, result.destination.address.begin());
        protocol = packet[6];
        offset = Ipv6HeaderBytes;
        total = packetLength(be16(packet, 4), offset);

        // Walk bounded IPv6 extension chains, accepting atomic fragments only.
        for (int extension = 0; extension < MaximumIpv6Extensions; ++extension)
        {
            if (protocol != IpProtocolFragment && !isIpv6Extension(protocol))
                break;
            if (offset + 8 > std::min(total, packet.size()))
            {
                ++counters.malformed;
                return {};
            }
            if (protocol == IpProtocolFragment && (be16(packet, offset + 2) & Ipv6FragmentMask))
            {
                ++counters.fragments;
                return {};
            }
            if (protocol == IpProtocolAh)
            {
                if (!readAuthenticationHeader())
                {
                    ++counters.malformed;
                    return {};
                }
                continue;
            }
            const size_t length = protocol == IpProtocolFragment ? Ipv6FragmentBytes : (packet[offset + 1] + 1ULL) * 8;
            protocol = packet[offset];
            offset += length;
        }
    }
    else
    {
        ++counters.malformed;
        return {};
    }
    if (protocol == IpProtocolAh && !readAuthenticationHeader())
    {
        ++counters.malformed;
        return {};
    }

    // Native SCTP and tunnel headers must be complete before their own framing can be checked.
    if (protocol == IpProtocolSctp || protocol == IpProtocolGre || protocol == IpProtocolL2tp)
    {
        if (total > packet.size() || offset > total)
        {
            ++(total > packet.size() ? counters.truncated : counters.malformed);
            return {};
        }
        result.protocol = protocol;
        result.payload = packet.subspan(offset, total - offset);
        if (protocol == IpProtocolSctp && result.payload.size() >= 12)
        {
            result.source.port = be16(result.payload, 0);
            result.destination.port = be16(result.payload, 2);
        }
        return result;
    }
    if (protocol == IpProtocolEsp || (result.ipsecSpi && !isTcpOrUdp(protocol)))
    {
        if (offset > std::min(total, packet.size()) || (protocol == IpProtocolEsp &&
            (offset + 10 > std::min(total, packet.size()) || !be32(packet, offset))))
        {
            ++counters.malformed;
            return {};
        }
        if (protocol == IpProtocolEsp)
        {
            result.ipsecProtocol = IpProtocolEsp;
            result.ipsecSpi = be32(packet, offset);
            result.ipsecSequence = be32(packet, offset + 4);
        }
        result.protocol = result.ipsecProtocol;
        result.payload = packet.subspan(offset, std::min(total, packet.size()) - offset);
        if (total > packet.size()) ++counters.truncated;
        return result;
    }
    if (!isTcpOrUdp(protocol))
    {
        ++counters.unsupported;
        return {};
    }

    // Captured TCP prefixes remain useful; sequence numbers preserve gaps beyond the capture limit.
    result.truncated = total > packet.size() || (offloadLength && captureLimit);
    if (result.truncated)
        ++counters.truncated;
    packet = packet.first(std::min(total, packet.size()));
    if (protocol == IpProtocolUdp)
    {
        if (offset + 8 > packet.size())
        {
            ++counters.malformed;
            return {};
        }
        const size_t length = be16(packet, offset + 4);
        if (length < 8 || length > total - offset)
        {
            ++counters.malformed;
            return {};
        }
        if (length > packet.size() - offset)
        {
            if (!result.truncated)
                ++counters.truncated;
            return {};
        }
        result.protocol = IpProtocolUdp;
        result.source.port = be16(packet, offset);
        result.destination.port = be16(packet, offset + 2);
        result.payload = packet.subspan(offset + 8, length - 8);
        return result;
    }
    if (offset + 20 > packet.size())
    {
        ++counters.malformed;
        return {};
    }

    // Offload can make checksums appear invalid at this capture layer.
    const size_t header = (packet[offset + 12] >> 4) * 4;
    if (header < 20 || offset + header > packet.size())
    {
        ++counters.malformed;
        return {};
    }
    if (offloadLength && (offset + header == packet.size() || (packet[offset + 13] & 0x26) ||
        be16(packet, offset + 18)))
    {
        ++counters.malformed;
        return {};
    }
    result.source.port = be16(packet, offset);
    result.destination.port = be16(packet, offset + 2);
    result.sequence = be32(packet, offset + 4);
    result.flags = packet[offset + 13];
    result.payload = packet.subspan(offset + header);
    return result;
}

void TcpStream::begin(uint32_t sequence)
{
    if (!initialized_)
    {
        next_ = sequence;
        initialized_ = true;
    }
}

bool TcpStream::feed(uint32_t sequence, Bytes bytes, const Sink& sink)
{
    if (malformed_)
        return false;
    if (bytes.empty())
        return true;
    begin(sequence);
    auto distance = std::bit_cast<int32_t>(sequence - next_);

    // Reject contradictory queued bytes before any part of an overlapping segment reaches a parser.
    for (const auto& segment : pending_)
    {
        const int64_t offset = std::bit_cast<int32_t>(segment.sequence - next_);
        const auto first = std::max<int64_t>(distance, offset);
        const auto last = std::min(distance + static_cast<int64_t>(bytes.size()),
            offset + static_cast<int64_t>(segment.bytes.size()));
        if (first < last && !std::equal(bytes.begin() + (first - distance),
            bytes.begin() + (last - distance), segment.bytes.begin() + (first - offset)))
        {
            malformed_ = true;
            return false;
        }
    }
    if (distance > 0)
    {
        // Charge only additional storage for retransmissions within the sparse reorder window.
        for (auto& segment : pending_)
        {
            const int64_t offset = std::bit_cast<int32_t>(segment.sequence - sequence);
            if (offset <= 0 && offset + static_cast<int64_t>(segment.bytes.size()) >=
                static_cast<int64_t>(bytes.size()))
                return true;
            if (segment.sequence != sequence)
                continue;
            const auto additional = bytes.size() > segment.bytes.capacity() ?
                bytes.size() - segment.bytes.capacity() : 0;
            constexpr size_t MaximumReassemblyMemoryBytes = 512 * 1024;
            if (memory() + additional > MaximumReassemblyMemoryBytes)
            {
                limited_ = true;
                return false;
            }
            segment.bytes.reserve(bytes.size());
            segment.bytes.assign(bytes.begin(), bytes.end());
            return true;
        }
        constexpr size_t MaximumReassemblyMemoryBytes = 512 * 1024;
        constexpr size_t MaximumPendingSegments = 64;
        if (distance > MaximumStreamInspectionBytes || pending_.size() >= MaximumPendingSegments ||
            memory() + bytes.size() > MaximumReassemblyMemoryBytes)
        {
            limited_ = true;
            return false;
        }
        pending_.push_back({sequence, {bytes.begin(), bytes.end()}});
        return true;
    }
    const auto overlap = next_ - sequence;
    if (overlap >= bytes.size())
        return true;
    bytes = bytes.subspan(overlap);
    if (!sink(bytes))
        return false;
    next_ += static_cast<uint32_t>(bytes.size());

    // Sequence differences remain signed across the TCP sequence-number wrap.
    while (!pending_.empty())
    {
        const auto found = std::ranges::min_element(pending_, [this](const Segment& a, const Segment& b)
        {
            return std::bit_cast<int32_t>(a.sequence - next_) < std::bit_cast<int32_t>(b.sequence - next_);
        });
        distance = std::bit_cast<int32_t>(found->sequence - next_);
        if (distance > 0)
            break;
        const auto skipped = next_ - found->sequence;
        if (skipped < found->bytes.size())
        {
            const Bytes remaining = Bytes(found->bytes).subspan(skipped);
            if (!sink(remaining))
                return false;
            next_ += static_cast<uint32_t>(remaining.size());
        }
        pending_.erase(found);
    }
    return true;
}

size_t TcpStream::memory() const
{
    size_t result = pending_.capacity() * sizeof(Segment);
    for (const auto& segment : pending_)
        result += segment.bytes.capacity();
    return result;
}

}
