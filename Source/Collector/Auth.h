#pragma once

#include "Crypto.h"

namespace Cipherazzi
{
[[nodiscard]] bool parseSnmp(Bytes message, Json& fields);

// Total encoded size of a Kerberos message (tag, length, and content) read from its first bytes; zero if implausible.
// `incomplete` is set when a plausible prefix ends before its length does.
size_t kerberosMessageSize(Bytes prefix, bool* incomplete = nullptr);

// One DER-encoded Kerberos message; evidence is published only after the whole message is valid.
[[nodiscard]] bool parseKerberos(Bytes message, Json& fields);

// Size declared by a Kerberos change-password message (RFC 3244) read from its first bytes; zero if implausible.
size_t passwordMessageSize(Bytes prefix, bool* incomplete = nullptr);

// One change-password request or reply; the new password and the result of a completed change stay encrypted.
[[nodiscard]] bool parsePasswordChange(Bytes message, Json& fields);

// An SMB2 security buffer (SPNEGO, Kerberos, or NTLMSSP); undecodable tokens are flagged, never fatal.
void parseSecurityBuffer(Bytes buffer, bool response, Json& fields);

// Total encoded size of an LDAP message read from its first bytes; zero if they do not begin one.
// `incomplete` is set when a plausible prefix ends before the operation it carries is visible.
size_t ldapMessageSize(Bytes prefix, bool* incomplete = nullptr);

struct LdapMessageInfo
{
    uint32_t id{};
    uint8_t operation{};
    bool bind{};
};

// One LDAP message. Bind and StartTLS exchanges yield evidence; every other operation is valid and yields none.
[[nodiscard]] bool parseLdap(Bytes message, Json& fields, LdapMessageInfo* info = nullptr,
    uint32_t expectedStartTlsId = 0);

// How a SASL security layer protects the buffer that begins with these bytes, its four-byte length included:
// "Signed", "Sealed", or only that a layer is present.
const char* saslProtection(Bytes prefix);
}
