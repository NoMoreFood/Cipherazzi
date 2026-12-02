#pragma once

#include "Tls.h"
#include "Crypto.h"
#include <map>
#include <optional>

namespace Cipherazzi
{
struct ProtocolEvidence
{
    Json fields;
    size_t retainedBytes{};
    void measure();
};

struct VpnPacket
{
    Observation::Protocol protocol{};
    Json fields;
    Bytes tls;
    uint32_t packetId{};
    bool client{true}, roleKnown{true}, reset{};
    bool startsHandshake() const { return tls.size() > TlsRecordHeaderBytes && tls[0] == TlsRecordHandshake; }
    [[nodiscard]] bool bindOpenVpnSession(const Observation& observation, bool fromClient);
};

[[nodiscard]] std::optional<VpnPacket> parseVpn(Bytes bytes);
void applyVpn(Observation& observation, const VpnPacket& packet);
std::string protocolName(Observation::Protocol protocol);

class OpenVpnStream
{
public:
    [[nodiscard]] bool feed(const VpnPacket& packet, const TlsStream::Sink& sink);
    void selectVersion(uint16_t version) { tls_.selectVersion(version); }
    size_t memory() const;

private:
    std::map<uint32_t, std::vector<uint8_t>> pending_;
    TlsStream tls_;
    uint32_t next_{1};
};
}
