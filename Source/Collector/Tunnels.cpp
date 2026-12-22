#include "Engine.h"

namespace Cipherazzi
{
bool parsePptpControl(Bytes bytes, Json& fields)
{
    // The fixed RFC 2637 message sizes include the common header. Skip names, numbers and error strings.
    static constexpr uint16_t lengths[]{0, 156, 156, 16, 16, 16, 20, 168, 32, 220, 24, 28, 16, 148, 40, 24};
    static constexpr const char* names[]{"", "Start-Control-Connection-Request", "Start-Control-Connection-Reply",
        "Stop-Control-Connection-Request", "Stop-Control-Connection-Reply", "Echo-Request", "Echo-Reply",
        "Outgoing-Call-Request", "Outgoing-Call-Reply", "Incoming-Call-Request", "Incoming-Call-Reply",
        "Incoming-Call-Connected", "Call-Clear-Request", "Call-Disconnect-Notify", "WAN-Error-Notify",
        "Set-Link-Info"};
    if (bytes.size() < 12 || be16(bytes, 0) != bytes.size() || be16(bytes, 2) != 1 ||
        be32(bytes, 4) != 0x1a2b3c4d || be16(bytes, 10))
        return false;
    const auto type = be16(bytes, 8);
    if (!type || type >= std::size(lengths) || lengths[type] != bytes.size())
        return false;
    fields["pptp_control_message"] = names[type];
    if (type == 1 || type == 2)
    {
        fields[type == 1 ? "pptp_requested_version" : "pptp_reply_version"] =
            std::to_string(bytes[12]) + "." + std::to_string(bytes[13]);
        if (type == 2)
            fields["pptp_start_result"] = bytes[14];
    }
    else if (type == 7 || type == 9)
        fields["pptp_call_request_id"] = be16(bytes, 12);
    else if (type == 8 || type == 10)
    {
        fields["pptp_call_reply_id"] = be16(bytes, 12);
        fields["pptp_peer_call_id"] = be16(bytes, 14);
        fields["pptp_call_result"] = bytes[16];
    }
    return true;
}

static bool pppNegotiation(Bytes bytes, Json& fields)
{
    // Accept compressed address/control and protocol fields. Authentication packets can contain credentials.
    if (bytes.size() >= 2 && be16(bytes, 0) == 0xff03)
        bytes = bytes.subspan(2);
    if (bytes.empty() || (!(bytes[0] & 1) && bytes.size() < 2))
        return false;
    const bool shortProtocol = (bytes[0] & 1) != 0;
    const auto protocol = shortProtocol ? bytes[0] : be16(bytes, 0);
    bytes = bytes.subspan(shortProtocol ? 1 : 2);
    if (!(protocol & 1) || bytes.empty())
        return false;
    if (protocol == 0x00fd)
    {
        if (bytes.size() < 2)
            return false;
        fields["ppp_compressed_datagram_observed"] = true;
        return true;
    }
    if (protocol != 0xc021 && protocol != 0x80fd && protocol != 0xc023 && protocol != 0xc223 && protocol != 0xc227)
        return true;
    if (bytes.size() < 4 || be16(bytes, 2) < 4 || be16(bytes, 2) > bytes.size())
        return false;
    if (protocol == 0xc023 || protocol == 0xc223 || protocol == 0xc227)
    {
        fields["ppp_authentication_observed"] = protocol == 0xc023 ? "PAP" : protocol == 0xc223 ? "CHAP" : "EAP";
        return true;
    }

    // Distinguish proposals, acknowledgments, negative acknowledgments and rejected options.
    const auto code = bytes[0];
    if (code < 1 || code > 4)
        return true;
    static constexpr const char* suffix[]{"", "_requested", "_acknowledged", "_nak", "_rejected"};
    auto options = bytes.subspan(4, be16(bytes, 2) - 4);
    for (unsigned count = 0; !options.empty(); ++count)
    {
        if (count >= 128 || options.size() < 2 || options[1] < 2 || options[1] > options.size())
            return false;
        const auto option = options.first(options[1]);
        options = options.subspan(option.size());
        if (protocol == 0xc021 && option[0] == 3)
        {
            if (option.size() < 4)
                return false;
            const auto id = be16(option, 2);
            std::string method = id == 0xc023 ? "PAP" : id == 0xc227 ? "EAP" : hex16(id);
            if (id == 0xc223)
            {
                if (option.size() != 5)
                    return false;
                method = option[4] == 5 ? "CHAP-MD5" : option[4] == 0x80 ? "MS-CHAP" :
                    option[4] == 0x81 ? "MS-CHAPv2" : "CHAP";
            }
            fields[std::string("ppp_authentication") + suffix[code]] = method;
        }
        else if (protocol == 0x80fd && option[0] == 18)
        {
            if (option.size() != 6)
                return false;
            const auto bits = be32(option, 2);
            if (!(bits & 0xe0))
                continue;
            auto sizes = Json::array();
            if (bits & 0x20) sizes.push_back(40);
            if (bits & 0x80) sizes.push_back(56);
            if (bits & 0x40) sizes.push_back(128);
            fields[std::string("ppp_mppe_key_bits") + suffix[code]] = std::move(sizes);
            fields[std::string("ppp_mppe_stateless") + suffix[code]] = (bits & 0x01000000) != 0;
        }
    }
    return true;
}

static bool l2tpControl(Bytes bytes, bool v3, Json& fields)
{
    // A zero-length body acknowledges an assigned tunnel or control connection without any AVPs.
    if (bytes.size() < 12 || be16(bytes, 2) != bytes.size())
        return false;
    if (bytes.size() == 12)
    {
        if (!(v3 ? be32(bytes, 4) : be16(bytes, 4)))
            return false;
        fields["l2tp_message"] = "ZLB ACK";
        return true;
    }

    // Other control messages must start with an unhidden standard Message Type AVP.
    auto attributes = bytes.subspan(12);
    for (unsigned count = 0; !attributes.empty(); ++count)
    {
        if (count >= 128 || attributes.size() < 6)
            return false;
        const auto flags = be16(attributes, 0);
        const size_t length = flags & 0x03ff;
        if ((flags & 0x3c00) || length < 6 || length > attributes.size())
            return false;
        const auto vendor = be16(attributes, 2), type = be16(attributes, 4);
        const auto value = attributes.subspan(6, length - 6);
        attributes = attributes.subspan(length);
        if (!count)
        {
            if (vendor || type || (flags & 0x4000) || value.size() != 2)
                return false;
            static constexpr const char* names[]{"", "SCCRQ", "SCCRP", "SCCCN", "StopCCN", "", "HELLO",
                "OCRQ", "OCRP", "OCCN", "ICRQ", "ICRP", "ICCN", "", "CDN", "WEN", "SLI", "MDMST", "SRRQ", "SRRP",
                "ACK", "FSQ", "FSR", "MSRQ", "MSRP", "MSE", "MSI", "MSEN", "CSUN", "CSURQ"};
            const auto message = be16(value, 0);
            if (message >= std::size(names) || !*names[message])
                return false;
            fields["l2tp_message"] = names[message];
            continue;
        }
        if (flags & 0x4000)
        {
            fields["l2tp_hidden_attributes"] = true;
            continue;
        }
        if (vendor)
            continue;
        if (type == 0)
            return false;
        if (!v3 && (type == 9 || type == 14))
        {
            if (value.size() != 2)
                return false;
            fields[type == 9 ? "l2tp_assigned_tunnel_id" : "l2tp_assigned_session_id"] = be16(value, 0);
        }
        else if (v3 && (type == 61 || type == 63 || type == 64))
        {
            if (value.size() != 4)
                return false;
            fields[type == 61 ? "l2tp_assigned_control_id" : type == 63 ? "l2tp_local_session_id" :
                "l2tp_remote_session_id"] = be32(value, 0);
        }
        else if (type == 11 || type == 13)
            fields[type == 11 ? "l2tp_challenge_present" : "l2tp_challenge_response_present"] = true;
        else if (v3 && type == 59 && !value.empty())
            fields["l2tp_message_digest_type"] = value[0];
    }
    return true;
}

bool Engine::inspectTunnel(const TransportPacket& packet, int64_t timestampUs)
{
    auto bytes = packet.payload;
    if (packet.truncated || bytes.size() < 6)
        return false;
    const auto flags = be16(bytes, 0);
    const FlowKey path{packet.source, packet.destination};
    Json fields;
    if (packet.protocol == IpProtocolGre)
    {
        // PPTP enhanced GRE uses a Call ID instead of a generic GRE key.
        if (bytes.size() < 8 || (flags & 0xef7f) != 0x2001 || be16(bytes, 2) != 0x880b)
            return false;
        const size_t header = 8 + ((flags & 0x1000) ? 4 : 0) + ((flags & 0x80) ? 4 : 0);
        const size_t length = be16(bytes, 4);
        if (header + length != bytes.size() || bool(flags & 0x1000) != (length != 0))
            return false;
        const auto id = be16(bytes, 6);
        const TransportKey key{path, Observation::Protocol::Pptp, id};
        if (length && !pppNegotiation(bytes.subspan(header), fields))
            return false;
        if (!transports_.contains(key))
            fields["pptp_gre_call_id"] = id;
        noteTransport(key, timestampUs, std::move(fields), packet.loopback);
        return true;
    }

    // L2TPv3 over IP prefixes control messages with the reserved zero Session ID.
    const bool native = packet.protocol == IpProtocolL2tp;
    if (native)
    {
        if (be32(bytes, 0) != 0 || be16(bytes, 4) != 0xc803)
            return false;
        bytes = bytes.subspan(4);
    }
    const auto header = be16(bytes, 0);
    if (header == 0xc802 || header == 0xc803)
    {
        const bool v3 = header == 0xc803;
        if (!l2tpControl(bytes, v3, fields))
            return false;
        fields["l2tp_version"] = v3 ? 3 : 2;
        if (v3)
            fields["l2tp_control_id"] = be32(bytes, 4);
        else
        {
            fields["l2tp_tunnel_id"] = be16(bytes, 4);
            fields["l2tp_session_id"] = be16(bytes, 6);
        }

        // Control messages can allocate a new tunnel before a peer has an ID. Record each independently.
        auto evidence = std::make_shared<ProtocolEvidence>();
        evidence->fields = std::move(fields);
        Observation row;
        row.source = packet.source;
        row.destination = packet.destination;
        row.protocol = Observation::Protocol::L2tp;
        row.firstUs = row.lastUs = timestampUs;
        row.udp = !native;
        row.loopback = packet.loopback;
        row.closeReason = "L2TP control message observed";
        emitMessage(row, std::move(evidence));
        return true;
    }

    // A data header alone has little identifying information. Require the L2TP service port and PPP framing.
    if ((header & 0xb4ff) != 2 || (packet.source.port != 1701 && packet.destination.port != 1701))
        return false;
    size_t cursor = 2;
    if (header & 0x4000)
    {
        if (be16(bytes, 2) != bytes.size())
            return false;
        cursor += 2;
    }
    if (cursor + 4 > bytes.size())
        return false;
    const auto tunnel = be16(bytes, cursor), session = be16(bytes, cursor + 2);
    const TransportKey key{path, Observation::Protocol::L2tp, be32(bytes, cursor)};
    cursor += 4 + ((header & 0x800) ? 4 : 0);
    if (header & 0x200)
    {
        if (cursor + 2 > bytes.size())
            return false;
        cursor += 2 + be16(bytes, cursor);
    }
    if (!session || !tunnel || cursor >= bytes.size() || !pppNegotiation(bytes.subspan(cursor), fields))
        return false;
    if (!transports_.contains(key))
    {
        fields["l2tp_version"] = 2;
        fields["l2tp_tunnel_id"] = tunnel;
        fields["l2tp_session_id"] = session;
    }
    noteTransport(key, timestampUs, std::move(fields), packet.loopback);
    return true;
}
}
