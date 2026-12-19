#include "ApplicationProtocols.h"
#include "Tls.h"

namespace Cipherazzi
{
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

    // Concatenate EAP-Message attributes within this packet only. Never retain identities or TLS fragments.
    const Bytes eap(fragments);
    if (eap.size() < 4 || be16(eap, 2) != eap.size() || eap[0] < 1 || eap[0] > 4 ||
        (eap[0] > 2 ? eap.size() != 4 : eap.size() < 5))
        return false;
    fields["eap_code"] = eap[0];
    if (eap.size() == 4)
        return true;
    fields["eap_method_id"] = eap[4];
    if (eap[4] != 13)
        return true;
    if (eap.size() < 6 || (eap[5] & 0x1f))
        return false;
    fields["eap_method"] = "EAP-TLS";
    fields["eap_tls_start"] = (eap[5] & 0x20) != 0;
    fields["eap_tls_more_fragments"] = (eap[5] & 0x40) != 0;
    const size_t offset = (eap[5] & 0x80) ? 10 : 6;
    if (eap.size() < offset || (offset == 10 && be32(eap, 6) < eap.size() - offset))
        return false;
    const auto tls = eap.subspan(offset);
    if ((eap[5] & 0x60) || tls.size() < 9 || tls[0] != 22 || tls[1] != 3 || !isTlsHello(tls[5]))
        return true;
    const auto length = be32(tls, 5) & 0xffffff;
    if (be16(tls, 3) > tls.size() - 5 || length + 4 > be16(tls, 3))
        return true;
    Hello hello;
    hello.type = tls[5];
    hello.client = hello.type == TlsClientHello;
    if (!parseHello(tls.subspan(9, length), hello))
        return false;
    if (hello.client)
        fields["eap_tls_client_hello"] = true;
    else if (!hello.retry)
    {
        fields["eap_tls_selected_version"] = versionName(hello.version);
        fields["eap_tls_selected_cipher"] = cipherName(hello.cipher);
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
