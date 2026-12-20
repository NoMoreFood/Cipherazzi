#include "ApplicationProtocols.h"
#include "Tls.h"
#include <charconv>
#include <cctype>

namespace Cipherazzi
{
static bool parseEap(Bytes eap, Json& fields);

bool parseEapol(Bytes bytes, Json& fields)
{
    // EAPOL length excludes link padding. Ignore key frames and vendor-specific payloads.
    if (bytes.size() < 4 || bytes[0] < 1 || bytes[0] > 3 || bytes[1] > 2)
        return false;
    const auto size = be16(bytes, 2);
    if (size > bytes.size() - 4 || (bytes[1] ? size != 0 : !parseEap(bytes.subspan(4, size), fields)))
        return false;
    fields["eapol_version"] = bytes[0];
    fields["eapol_type"] = bytes[1] == 0 ? "EAP" : bytes[1] == 1 ? "Start" : "Logoff";
    return true;
}

bool parseRadius(Bytes bytes, bool client, Json& fields)
{
    // Limit collection to complete RADIUS packets and public authentication method metadata.
    if (bytes.size() < 20 || bytes.size() > 4096 || be16(bytes, 2) != bytes.size())
        return false;
    const auto code = bytes[0];
    const char* operation = code == 1 ? "Access-Request" : code == 2 ? "Access-Accept" :
        code == 3 ? "Access-Reject" : code == 4 ? "Accounting-Request" : code == 5 ? "Accounting-Response" :
        code == 11 ? "Access-Challenge" : nullptr;
    if (!operation || client != (code == 1 || code == 4))
        return false;
    fields["radius_operation"] = operation;
    std::vector<uint8_t> fragments;
    bool authenticator = false;
    for (auto attributes = bytes.subspan(20); !attributes.empty();)
    {
        if (attributes.size() < 2 || attributes[1] < 2 || attributes[1] > attributes.size())
            return false;
        const auto value = attributes.subspan(2, attributes[1] - 2);
        if (attributes[0] == 79)
            fragments.insert(fragments.end(), value.begin(), value.end());
        if (attributes[0] == 80)
        {
            if (authenticator || value.size() != 16)
                return false;
            authenticator = true;
        }
        attributes = attributes.subspan(attributes[1]);
    }
    fields["radius_message_authenticator_present"] = authenticator;
    if (fragments.empty())
        return true;

    return parseEap(fragments, fields);
}

static bool parseEap(Bytes eap, Json& fields)
{
    if (eap.size() < 4 || be16(eap, 2) != eap.size() || eap[0] < 1 || eap[0] > 4 ||
        (eap[0] > 2 ? eap.size() != 4 : eap.size() < 5))
        return false;
    fields["eap_code"] = eap[0];
    if (eap.size() == 4)
        return true;
    fields["eap_method_id"] = eap[4];
    const auto method = eap[4];
    if (method != 13 && method != 21 && method != 25)
        return true;
    if (eap.size() < 6 || (eap[5] & (method == 13 ? 0x1f : 0x18)))
        return false;
    fields["eap_method"] = method == 13 ? "EAP-TLS" : method == 21 ? "EAP-TTLS" : "PEAP";
    fields["eap_tls_start"] = (eap[5] & 0x20) != 0;
    fields["eap_tls_more_fragments"] = (eap[5] & 0x40) != 0;
    const size_t offset = (eap[5] & 0x80) ? 10 : 6;
    if (eap.size() < offset || (offset == 10 && be32(eap, 6) < eap.size() - offset))
        return false;
    const auto tls = eap.subspan(offset);
    // A fragmented flight can begin with a complete hello followed by a partial certificate record.
    // Inspect only the complete hello in this packet, without joining unrelated authentication exchanges.
    if ((eap[5] & 0x20) || tls.size() < 9 || tls[0] != 22 || tls[1] != 3 || !isTlsHello(tls[5]) ||
        (tls[5] == TlsClientHello) != (eap[0] == 2))
        return true;
    const auto length = be32(tls, 5) & 0xffffff;
    if (be16(tls, 3) > tls.size() - 5 || length + 4 > be16(tls, 3))
        return true;
    Hello hello;
    hello.type = tls[5];
    hello.client = hello.type == TlsClientHello;
    if (!parseHello(tls.subspan(9, length), hello))
        return true;
    if (hello.client)
        fields["eap_tls_client_hello"] = true;
    else if (!hello.retry)
    {
        fields["eap_tls_selected_version"] = versionName(hello.version);
        fields["eap_tls_selected_cipher"] = cipherName(hello.cipher);
    }
    return true;
}

Startup parseKafka(Bytes bytes, FramedMessage& message)
{
    // Client request header v1/v2. Skip the correlation and client identifiers.
    if (bytes.size() < 4)
        return Startup::Incomplete;
    const auto length = be32(bytes, 0);
    if (length < 10 || length > 65536)
        return Startup::Unknown;
    if (bytes.size() < 14)
        return Startup::Incomplete;
    const auto api = be16(bytes, 4), version = be16(bytes, 6), client = be16(bytes, 12);
    if (!((api == 17 && version <= 1) || (api == 18 && version <= 4)) || (client > 32767 && client != 65535))
        return Startup::Unknown;
    if (bytes.size() < length + 4)
        return Startup::Incomplete;
    const auto end = length + 4;
    size_t cursor = 14 + (client == 65535 ? 0 : client);
    if (cursor > end)
        return Startup::Unknown;

    // Record only public, recognized SASL mechanism names. Never read SaslAuthenticate tokens.
    if (api == 17)
    {
        if (cursor + 2 >= end || be16(bytes, cursor) != end - cursor - 2)
            return Startup::Unknown;
        cursor += 2;
        const std::string_view mechanism(reinterpret_cast<const char*>(bytes.data() + cursor), end - cursor);
        if (mechanism != "PLAIN" && mechanism != "GSSAPI" && mechanism != "SCRAM-SHA-256" &&
            mechanism != "SCRAM-SHA-512" && mechanism != "OAUTHBEARER")
            return Startup::Unknown;
        message.fields["kafka_sasl_requested"] = mechanism;
    }
    else
    {
        // Flexible ApiVersions requests carry two compact strings between the empty tag sections.
        if (version >= 3)
        {
            if (cursor == end || bytes[cursor++] != 0)
                return Startup::Unknown;
            for (int i = 0; i < 2; ++i)
            {
                size_t size = 0;
                for (unsigned shift = 0;; shift += 7)
                {
                    if (cursor == end || shift > 14)
                        return Startup::Unknown;
                    const auto byte = bytes[cursor++];
                    size |= static_cast<size_t>(byte & 127) << shift;
                    if (!(byte & 128))
                        break;
                }
                if (size < 2 || size - 1 > end - cursor)
                    return Startup::Unknown;
                cursor += size - 1;
            }
            if (cursor == end || bytes[cursor++] != 0)
                return Startup::Unknown;
        }
        if (cursor != end)
            return Startup::Unknown;
        message.fields["kafka_api_versions_request"] = version;
    }
    message.kind = FramedMessage::Kind::Kafka;
    return Startup::Observed;
}

// Inspect the initial command only. Application identifiers, documents and credential values stay on the wire.
Startup parseStartup(Bytes bytes, uint16_t port, bool server, FramedMessage& message)
{
    if (bytes.size() < 4)
        return Startup::Incomplete;
    const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    auto& fields = message.fields;
    if (port == 5672 || port == 5671)
    {
        if (!text.starts_with("AMQP"))
            return Startup::Unknown;
        if (bytes.size() < 8)
            return Startup::Incomplete;
        const auto header = be32(bytes, 4);
        if (header != 0x00000901 && header != 0x00010000 && header != 0x02010000 && header != 0x03010000)
            return Startup::Unknown;
        message.kind = FramedMessage::Kind::Amqp;
        fields["amqp_version"] = header == 0x00000901 ? "0-9-1" : "1.0";
        fields[server ? "amqp_server_layer" : "amqp_client_layer"] = bytes[4] == 2 ? "TLS" :
            bytes[4] == 3 ? "SASL" : "AMQP";
        return bytes[4] == 2 ? Startup::Upgrade : Startup::Observed;
    }
    if (server)
        return Startup::Unknown;
    if (port == 1883 || port == 8883)
    {
        // Validate CONNECT framing and its length-delimited fields without storing the payload.
        if (bytes[0] != 0x10)
            return Startup::Unknown;
        size_t cursor = 1, length = 0;
        auto variable = [&](size_t& value, size_t end)
        {
            for (unsigned shift = 0; shift < 28 && cursor < end; shift += 7)
            {
                const auto byte = bytes[cursor++];
                value |= static_cast<size_t>(byte & 127) << shift;
                if (!(byte & 128))
                    return true;
            }
            return false;
        };
        if (!variable(length, bytes.size()))
            return bytes.size() < 5 ? Startup::Incomplete : Startup::Unknown;
        if (length < 12 || length > MaximumStreamInspectionBytes - cursor)
            return Startup::Unknown;
        const auto end = cursor + length;
        if (end > bytes.size())
            return Startup::Incomplete;
        if (be16(bytes, cursor) != 4 || text.substr(cursor + 2, 4) != "MQTT")
            return Startup::Unknown;
        const auto level = bytes[cursor + 6], flags = bytes[cursor + 7];
        if ((level != 4 && level != 5) || (flags & 1) || (flags & 24) == 24 ||
            (!(flags & 4) && (flags & 56)) || (level == 4 && (flags & 64) && !(flags & 128)))
            return Startup::Unknown;
        cursor += 10;
        auto skip = [&]
        {
            if (cursor + 2 > end)
                return false;
            cursor += 2 + be16(bytes, cursor);
            return cursor <= end;
        };
        auto properties = [&]
        {
            size_t size = 0;
            if (level != 5)
                return true;
            if (!variable(size, end) || size > end - cursor)
                return false;
            cursor += size;
            return true;
        };
        if (!properties() || !skip() || ((flags & 4) && (!properties() || !skip() || !skip())) ||
            ((flags & 128) && !skip()) || ((flags & 64) && !skip()) || cursor != end)
            return Startup::Unknown;
        message.kind = FramedMessage::Kind::Mqtt;
        fields["mqtt_version"] = level == 4 ? "3.1.1" : "5.0";
        fields["mqtt_password_field_observed"] = (flags & 64) != 0;
        return Startup::Observed;
    }
    if (port == 6379 || port == 6380)
    {
        // RESP command arrays are binary safe. Skip argument lengths without interpreting their contents.
        if (text.front() != '*')
            return Startup::Unknown;
        size_t cursor = 0, count = 0;
        auto number = [&](char marker, size_t& value)
        {
            if (cursor >= text.size() || text[cursor] != marker)
                return false;
            const auto end = text.find("\r\n", cursor);
            if (end == text.npos)
                return false;
            const auto result = std::from_chars(text.data() + cursor + 1, text.data() + end, value);
            cursor = end + 2;
            return result.ec == std::errc{} && result.ptr == text.data() + end;
        };
        if (!number('*', count))
            return text.size() < 12 && !text.contains("\r\n") ? Startup::Incomplete : Startup::Unknown;
        if (count == 0 || count > 32)
            return Startup::Unknown;
        std::string command;
        bool auth = false;
        for (size_t index = 0; index < count; ++index)
        {
            size_t length = 0;
            if (!number('$', length))
                return text.size() - cursor < 12 ? Startup::Incomplete : Startup::Unknown;
            if (length > MaximumStreamInspectionBytes)
                return Startup::Unknown;
            if (cursor + length + 2 > text.size())
                return Startup::Incomplete;
            if (text.substr(cursor + length, 2) != "\r\n")
                return Startup::Unknown;
            if (!index || (command == "HELLO" && length == 4 && index + 2 < count))
            {
                if (length > 16)
                    return Startup::Unknown;
                std::string token(text.substr(cursor, length));
                for (auto& ch : token)
                    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                if (!index)
                    command = token;
                else if (token == "AUTH")
                    auth = true;
            }
            cursor += length + 2;
        }
        if (command != "HELLO" && command != "PING" && command != "CLIENT" && command != "SELECT" &&
            !(command == "AUTH" && (count == 2 || count == 3)))
            return Startup::Unknown;
        message.kind = FramedMessage::Kind::Redis;
        fields["redis_command"] = command;
        fields["redis_auth_observed"] = auth || command == "AUTH";
        return Startup::Observed;
    }
    if (port == 27017)
    {
        // OP_MSG section zero and legacy OP_QUERY command documents carry the startup command first.
        auto little = [&](size_t offset)
        {
            return static_cast<size_t>(bytes[offset]) | (static_cast<size_t>(bytes[offset + 1]) << 8) |
                (static_cast<size_t>(bytes[offset + 2]) << 16) | (static_cast<size_t>(bytes[offset + 3]) << 24);
        };
        const auto size = little(0);
        if (size < 28 || size > MaximumStreamInspectionBytes)
            return Startup::Unknown;
        if (bytes.size() < 16)
            return Startup::Incomplete;
        const auto opcode = little(12);
        if ((opcode != 2013 && opcode != 2004) || little(8))
            return Startup::Unknown;
        if (size > bytes.size())
            return Startup::Incomplete;
        size_t cursor = 21;
        if (opcode == 2004)
        {
            const auto end = text.find('\0', 20);
            if (end >= size || !text.substr(20, end - 20).ends_with(".$cmd"))
                return Startup::Unknown;
            cursor = end + 9;
        }
        else if (bytes[20])
            return Startup::Unknown;
        if (cursor + 7 > size)
            return Startup::Unknown;
        const auto document = little(cursor);
        if (document < 7 || document > size - cursor || bytes[cursor + document - 1])
            return Startup::Unknown;
        const auto end = text.find('\0', cursor + 5);
        if (end >= cursor + document - 1)
            return Startup::Unknown;
        const auto command = text.substr(cursor + 5, end - cursor - 5);
        if (command != "hello" && command != "ismaster" && command != "isMaster" &&
            command != "saslStart" && command != "saslContinue" && command != "authenticate")
            return Startup::Unknown;
        message.kind = FramedMessage::Kind::MongoDb;
        fields["mongodb_command"] = command;
        fields["mongodb_framing"] = opcode == 2013 ? "OP_MSG" : "OP_QUERY";
        return Startup::Observed;
    }
    return Startup::Unknown;
}

bool parseStun(Bytes bytes, Json& fields)
{
    // ICE connectivity checks use dynamic ports. Inspect only control methods after the cookie prefilter.
    if (bytes.size() < 20 || be16(bytes, 2) != bytes.size() - 20 || bytes.size() % 4)
        return false;
    const auto type = be16(bytes, 0);
    const auto method = type & ~0x0110;
    const auto name = method == 1 ? "Binding" : method == 3 ? "Allocate" : method == 4 ? "Refresh" :
        method == 8 ? "CreatePermission" : method == 9 ? "ChannelBind" : nullptr;
    if (!name || ((type & 0x0110) == 0x10 && method != 1))
        return false;
    fields[method == 1 ? "stun_method" : "turn_method"] = name;
    fields["stun_message_class"] = type & 0x100 ? (type & 0x10 ? "Error response" : "Success response") :
        (type & 0x10 ? "Indication" : "Request");

    // Attribute values can identify users and peers. Record only protection indicators and ICE roles.
    for (auto attributes = bytes.subspan(20); !attributes.empty();)
    {
        const auto id = be16(attributes, 0), length = be16(attributes, 2);
        const size_t size = 4 + ((length + 3) & ~3);
        if (size > attributes.size())
            return false;
        if (id == 8 || id == 0x1c)
        {
            if (id == 8 ? length != 20 : (length < 16 || length > 32 || length % 4))
                return false;
            fields[id == 8 ? "stun_integrity_sha1_present" : "stun_integrity_sha256_present"] = true;
        }
        else if (id == 0x8029 || id == 0x802a)
        {
            if (length != 8 || method != 1 || fields.contains("stun_ice_role"))
                return false;
            fields["stun_ice_role"] = id == 0x8029 ? "Controlled" : "Controlling";
        }
        attributes = attributes.subspan(size);
    }
    return true;
}

bool parseDns(Bytes bytes, bool client, Json& fields)
{
    // Validate a standard question and skip names and records without retaining their contents.
    if (bytes.size() < 17 || (bytes[2] & 0x78) || (bytes[3] & 0x40) || be16(bytes, 4) != 1 ||
        client != ((bytes[2] & 0x80) == 0))
        return false;
    size_t cursor = 12;
    const auto records = be16(bytes, 6) + be16(bytes, 8) + be16(bytes, 10);
    for (int record = 0; record <= records; ++record)
    {
        const auto start = cursor;
        for (;;)
        {
            if (cursor >= bytes.size() || cursor - start >= 255)
                return false;
            const auto length = bytes[cursor++];
            if (!length)
                break;
            if (length >= 192 && cursor < bytes.size())
            {
                const size_t target = be16(bytes, cursor - 1) & 0x3fff;
                if (target < 12 || target >= start)
                    return false;
                ++cursor;
                break;
            }
            if (length > 63)
                return false;
            cursor += length;
        }
        if (cursor + (record ? 10 : 4) > bytes.size())
            return false;
        if (!record)
        {
            if (!be16(bytes, cursor) || !be16(bytes, cursor + 2))
                return false;
            fields["dns_question_type"] = be16(bytes, cursor);
            cursor += 4;
        }
        else
            cursor += 10 + be16(bytes, cursor + 8);
    }
    if (cursor != bytes.size())
        return false;
    fields["dns_transport"] = "Plain DNS";
    fields[client ? "dns_query_observed" : "dns_response_observed"] = true;
    if (!client)
        fields["dns_response_code"] = bytes[3] & 15;
    return true;
}
}
