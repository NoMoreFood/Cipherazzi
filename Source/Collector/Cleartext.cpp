#include "Cleartext.h"
#include "Auth.h"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <string_view>

namespace Cipherazzi
{
namespace CleartextDetail
{
std::string_view view(Bytes bytes)
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

bool starts(std::string_view text, std::string_view prefix)
{
    return text.size() >= prefix.size() && std::equal(prefix.begin(), prefix.end(), text.begin(),
        [](char left, char right) { return std::toupper(static_cast<unsigned char>(left)) ==
            std::toupper(static_cast<unsigned char>(right)); });
}

bool equalsIgnoreCase(std::string_view text, std::string_view name)
{
    return text.size() == name.size() && starts(text, name);
}

bool validToken(std::string_view value)
{
    return !value.empty() && std::ranges::all_of(value, [](unsigned char ch)
    {
        return lowerTokenChar(ch) || (ch >= 'A' && ch <= 'Z');
    });
}

constexpr bool invalidHttpFieldByte(unsigned char ch) { return ch != '\t' && (ch < 32 || ch == 127); }

std::string_view trim(std::string_view text)
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
        text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
        text.remove_suffix(1);
    return text;
}

std::vector<uint8_t> decodeBase64(std::string_view value)
{
    // Validate complete base64 groups and their padding before decoding.
    if (value.empty() || value.size() > MaximumHttpHeaders || value.size() % 4 == 1)
        return {};
    std::string padded(value);
    padded.append((4 - padded.size() % 4) % 4, '=');
    value = padded;
    std::vector<uint8_t> decoded;
    decoded.reserve(value.size() / 4 * 3);
    for (size_t offset = 0; offset < value.size(); offset += 4)
    {
        uint32_t bits = 0;
        int padding = 0;
        for (size_t index = 0; index < 4; ++index)
        {
            const auto character = value[offset + index];
            const int digit = character >= 'A' && character <= 'Z' ? character - 'A' :
                character >= 'a' && character <= 'z' ? character - 'a' + 26 :
                character >= '0' && character <= '9' ? character - '0' + 52 :
                character == '+' ? 62 : character == '/' ? 63 : -1;
            if (character == '=')
            {
                if (offset + 4 != value.size() || index < 2)
                    return {};
                ++padding;
                bits <<= 6;
            }
            else
            {
                if (digit < 0 || padding)
                    return {};
                bits = (bits << 6) | static_cast<unsigned>(digit);
            }
        }
        if ((padding == 1 && (bits & 0xff) != 0) || (padding == 2 && (bits & 0xffff) != 0))
            return {};
        decoded.push_back(static_cast<uint8_t>(bits >> 16));
        if (padding < 2)
            decoded.push_back(static_cast<uint8_t>(bits >> 8));
        if (!padding)
            decoded.push_back(static_cast<uint8_t>(bits));
    }
    return decoded;
}

bool plainCredentials(std::string_view value)
{
    const auto decoded = decodeBase64(value);
    const auto first = std::find(decoded.begin(), decoded.end(), 0);
    if (first == decoded.end())
        return false;
    const auto second = std::find(first + 1, decoded.end(), 0);
    return second != decoded.end() && second != first + 1;
}

bool hasArguments(std::string_view text, int needed)
{
    // Count protocol arguments while respecting quoted and escaped text.
    int count = 0;
    while (!text.empty())
    {
        text = trim(text);
        if (text.empty())
            break;
        if (text.front() == '"')
        {
            text.remove_prefix(1);
            bool closed = false;
            while (!text.empty())
            {
                const char value = text.front();
                text.remove_prefix(1);
                if (value == '\\' && !text.empty())
                    text.remove_prefix(1);
                else if (value == '"')
                {
                    closed = true;
                    break;
                }
            }
            if (!closed || (!text.empty() && text.front() != ' ' && text.front() != '\t'))
                return false;
        }
        else
        {
            const auto end = text.find_first_of(" \t");
            text.remove_prefix(end == std::string_view::npos ? text.size() : end);
        }
        ++count;
    }
    return count >= needed;
}
}
using namespace CleartextDetail;

CleartextProtocol identifyCleartext(Bytes prefix, uint16_t servicePort)
{
    const auto line = view(prefix);
    for (const auto method : {"GET ", "POST ", "PUT ", "HEAD ", "PATCH ", "DELETE ", "OPTIONS ",
        "CONNECT ", "TRACE ", "HTTP/1."})
        if (starts(line, method))
            return CleartextProtocol::Http;
    const auto first = line.substr(0, line.find("\r\n"));
    if (first.ends_with(" HTTP/1.0") || first.ends_with(" HTTP/1.1"))
        return CleartextProtocol::Http;
    if (servicePort == PortSmtp || servicePort == PortSubmission || servicePort == PortSmtps)
        return CleartextProtocol::Smtp;
    if (servicePort == PortImap || servicePort == PortImaps)
        return CleartextProtocol::Imap;
    if (servicePort == PortPop3 || servicePort == PortPop3s)
        return CleartextProtocol::Pop3;
    if (servicePort == PortFtp || servicePort == PortFtps)
        return CleartextProtocol::Ftp;
    if (starts(line, "EHLO ") || starts(line, "HELO ") || starts(line, "MAIL FROM:") ||
        starts(line, "AUTH PLAIN ") || starts(line, "AUTH LOGIN"))
        return CleartextProtocol::Smtp;
    if (starts(line, "CAPA\r\n") || starts(line, "APOP ") || starts(line, "STLS\r\n"))
        return CleartextProtocol::Pop3;
    if (starts(line, "USER ") || starts(line, "PASS "))
        return CleartextProtocol::None;
    if (starts(line, "TYPE ") || starts(line, "PASV\r\n") || starts(line, "EPSV\r\n"))
        return CleartextProtocol::Ftp;
    const auto space = line.find(' ');
    if (space <= 32 &&
        (starts(line.substr(space + 1), "LOGIN ") || starts(line.substr(space + 1), "AUTHENTICATE ") ||
            starts(line.substr(space + 1), "STARTTLS\r\n")))
        return CleartextProtocol::Imap;
    return CleartextProtocol::None;
}

bool parseHttp2Settings(Bytes bytes, Http2Settings& settings)
{
    if (bytes.size() % Http2SettingBytes)
        return false;
    for (size_t offset = 0; offset < bytes.size(); offset += Http2SettingBytes)
    {
        const auto id = be16(bytes, offset);
        const auto value = be32(bytes, offset + 2);
        if ((id == 1 && value > 65536) || (id == 2 && value > 1) || (id == 4 && value > 0x7fffffff) ||
            (id == 5 && (value < 16384 || value > 16777215)))
            return false;
        if (id == 1)
            settings.headerTable = value;
        else if (id == 5)
            settings.frameLimit = value;
    }
    return true;
}

static int httpStatusCode(std::string_view digits)
{
    if (digits.size() != 3 || digits[0] < '1' || digits[0] > '5' || digits[1] < '0' || digits[1] > '9' ||
        digits[2] < '0' || digits[2] > '9')
        return 0;
    return (digits[0] - '0') * 100 + (digits[1] - '0') * 10 + digits[2] - '0';
}

int http1Status(std::string_view line)
{
    if (!line.starts_with("HTTP/1.") || line.size() < 12 || (line[7] != '0' && line[7] != '1') ||
        line[8] != ' ' || (line.size() > 12 && line[12] != ' '))
        return 0;
    return httpStatusCode(line.substr(9, 3));
}

bool parseHttpRequestLine(std::string_view line, std::string_view& method, std::string_view& target)
{
    // Require a complete request line before treating arbitrary text as HTTP.
    const auto space = line.find(' ');
    if (space == std::string_view::npos || !validToken(line.substr(0, space)) ||
        (!line.ends_with(" HTTP/1.0") && !line.ends_with(" HTTP/1.1")) || line.size() <= space + 10)
        return false;
    method = line.substr(0, space);
    target = line.substr(space + 1, line.size() - space - 10);
    return std::ranges::none_of(target, [](unsigned char ch) { return ch <= 32 || ch == 127; });
}

bool parseHttpField(std::string_view line, std::string_view& name, std::string_view& value)
{
    const auto colon = line.find(':');
    if (colon == std::string_view::npos || !validToken(line.substr(0, colon)))
        return false;
    name = line.substr(0, colon);
    value = trim(line.substr(colon + 1));
    return std::ranges::none_of(value, invalidHttpFieldByte);
}

bool parseHttpChunkSize(std::string_view line, size_t& size)
{
    // A chunk extension may follow the hexadecimal size with optional whitespace.
    const auto digits = trim(line.substr(0, line.find(';')));
    const auto end = digits.data() + digits.size();
    const auto result = std::from_chars(digits.data(), end, size, 16);
    return result.ec == std::errc{} && result.ptr == end;
}

bool HttpStreamHeaders::add(std::string_view name, std::string_view value)
{
    // HPACK and QPACK preserve field order. Pseudo-fields are unique and precede regular fields.
    if (name.empty() || value.size() != trim(value).size() || std::ranges::any_of(value, invalidHttpFieldByte))
        return false;
    if (name.front() == ':')
    {
        if (regular || value.empty() || value.find_first_of(" \t") != std::string_view::npos)
            return false;
        pseudo = true;
        if (response)
        {
            if (name != ":status" || status)
                return false;
            status = httpStatusCode(value);
            return status && status != 101;
        }
        if (name == ":method" && method.empty() && validToken(value)) method = value;
        else if (name == ":scheme" && scheme.empty() && validToken(value)) scheme = value;
        else if (name == ":authority" && authority.empty()) authority = value;
        else if (name == ":path" && path.empty()) path = value;
        else if (name == ":protocol" && !extended && validToken(value)) extended = true;
        else return false;
        return true;
    }

    // A Host field can supply a missing authority, but cannot contradict it.
    regular = true;
    if (!response && name == "host")
    {
        if (!authority.empty() && authority != value)
            return false;
        authority = value;
    }
    return std::ranges::all_of(name, lowerTokenChar) && name != "connection" &&
        name != "upgrade" && name != "transfer-encoding" && name != "keep-alive" && name != "proxy-connection" &&
        (name != "te" || (!response && equalsIgnoreCase(value, "trailers")));
}

bool HttpStreamHeaders::complete() const
{
    if (response)
        return status != 0;
    if (method == "CONNECT" && !extended)
        return !authority.empty() && scheme.empty() && path.empty();
    return !method.empty() && !scheme.empty() && !path.empty() &&
        (!extended || (method == "CONNECT" && !authority.empty()));
}

bool parseHttpContentLength(std::string_view value, size_t& length, bool& seen)
{
    size_t parsed{};
    const auto result = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() || (seen && length != parsed))
        return false;
    length = parsed;
    seen = true;
    return true;
}

bool parseHttpTransferEncoding(std::string_view value, bool& chunked)
{
    // Only a final chunked coding supplies a reusable message boundary.
    for (;;)
    {
        const auto comma = value.find(',');
        const auto coding = trim(value.substr(0, comma));
        const auto name = trim(coding.substr(0, coding.find(';')));
        if (!validToken(name) || chunked)
            return false;
        chunked = equalsIgnoreCase(name, "chunked");
        if (comma == std::string_view::npos)
            return true;
        value.remove_prefix(comma + 1);
    }
}

bool parseHttpHeaders(Bytes header, Json& fields, size_t& bodyLength, bool& chunked,
    bool& closeDelimited, HttpMethod responseTo, HttpState* state)
{
    const auto text = view(header);
    const auto firstEnd = text.find("\r\n");
    if (firstEnd > MaximumTextLine ||
        header.size() > MaximumHttpHeaders || !text.ends_with("\r\n\r\n"))
        return false;
    const auto first = text.substr(0, firstEnd);
    const bool response = first.starts_with("HTTP/1.");
    const auto status = response ? http1Status(first) : 0;
    if (response && !status)
        return false;
    std::string_view method, host, upgrade, contentType;
    bool wsman = false, duplicateType = false;
    if (!response)
    {
        if (state)
            state->upgradeSettings.reset();

        std::string_view target;
        if (!parseHttpRequestLine(first, method, target) || method.size() > 32)
            return false;
        const auto path = target.substr(0, target.find('?'));
        wsman = method == "POST" && (equalsIgnoreCase(path, "/wsman") || starts(path, "/wsman/"));
    }
    const bool tunnel = responseTo == HttpMethod::Connect && status >= 200 && status < 300;
    const bool noBody = response && (responseTo == HttpMethod::Head || tunnel ||
        status < 200 || status == 204 || status == 304);
    size_t position = firstEnd + 2;
    bool lengthSeen = false, transferSeen = false;
    bodyLength = 0;
    chunked = closeDelimited = false;
    while (position < text.size())
    {
        const auto end = text.find("\r\n", position);
        if (end == std::string_view::npos)
            return false;
        if (end == position)
            break;
        std::string_view name, value;
        if (!parseHttpField(text.substr(position, end - position), name, value) || name.size() > 128)
            return false;
        if (wsman && equalsIgnoreCase(name, "Content-Type"))
        {
            duplicateType |= !contentType.empty();
            contentType = value;
        }
        if (!response && equalsIgnoreCase(name, "Host"))
        {
            if (!host.empty() && host != value)
                return false;
            host = value;
        }
        if (response && text.substr(9, 3) == "101" && equalsIgnoreCase(name, "Upgrade"))
            upgrade = value;
        if (!response && state && equalsIgnoreCase(name, "HTTP2-Settings"))
        {
            // An h2c response implicitly acknowledges the settings carried by the upgrade request.
            if (state->upgradeSettings || value.find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != std::string_view::npos)
                return false;
            std::string encoded(value);
            std::ranges::replace(encoded, '-', '+');
            std::ranges::replace(encoded, '_', '/');
            const auto decoded = decodeBase64(encoded);
            Http2Settings settings;
            if ((!value.empty() && decoded.empty()) || !parseHttp2Settings(decoded, settings))
                return false;
            state->upgradeSettings = settings;
        }
        const bool authorization = equalsIgnoreCase(name, "Authorization");
        const bool proxy = equalsIgnoreCase(name, "Proxy-Authorization");
        const bool proxyChallenge = equalsIgnoreCase(name, "Proxy-Authenticate");
        const bool challenge = equalsIgnoreCase(name, "WWW-Authenticate") || proxyChallenge;
        if ((!response && (authorization || proxy)) || (response && challenge))
        {
            auto schemeMatch = [&](std::string_view name)
            {
                return starts(value, name) && (value.size() == name.size() || value[name.size()] == ' ');
            };
            const bool basic = schemeMatch("Basic"), ntlm = schemeMatch("NTLM"),
                negotiate = schemeMatch("Negotiate");
            const auto scheme = basic ? "basic" : ntlm ? "ntlm" : negotiate ? "negotiate" : "";
            if (*scheme)
            {
                const auto size = std::string_view(scheme).size();
                const auto token = value.size() > size ? trim(value.substr(size + 1)) : std::string_view{};
                const auto basicDecoded = basic && !challenge ? decodeBase64(token) : std::vector<uint8_t>{};
                const bool valid = challenge || (basic ?
                    std::ranges::contains(basicDecoded, ':') :
                    !token.empty());
                if (valid)
                {
                    fields[std::string("http_") + scheme + (challenge ? "_challenge_observed" :
                        "_auth_observed")] = true;
                    if (proxy || proxyChallenge)
                        fields["http_proxy_auth_observed"] = true;
                    if (!basic)
                    {
                        const auto decoded = decodeBase64(token);
                        if (!decoded.empty())
                            parseSecurityBuffer(decoded, challenge, fields);
                    }
                }
            }
        }
        else if (!noBody && equalsIgnoreCase(name, "Content-Length"))
        {
            if (!parseHttpContentLength(value, bodyLength, lengthSeen))
                return false;
        }
        else if (!noBody && equalsIgnoreCase(name, "Transfer-Encoding"))
        {
            transferSeen = true;
            if (!parseHttpTransferEncoding(value, chunked))
                return false;
        }
        position = end + 2;
    }
    if ((transferSeen && lengthSeen) || (!response && transferSeen && !chunked))
        return false;
    closeDelimited = response && !noBody && !chunked && !lengthSeen;

    // Report the declared WinRM message envelope independently of HTTP authentication and TLS.
    if (wsman && !duplicateType && (bodyLength || chunked))
    {
        const auto type = trim(contentType.substr(0, contentType.find(';')));
        if (equalsIgnoreCase(type, "application/soap+xml"))
            fields["winrm_soap_observed"] = true;
        else if (equalsIgnoreCase(type, "multipart/encrypted") || equalsIgnoreCase(type, "multipart/x-multi-encrypted"))
        {
            while (const auto separator = contentType.find(';') + 1)
            {
                contentType.remove_prefix(separator);
                const auto parameter = trim(contentType.substr(0, contentType.find(';')));
                const auto equal = parameter.find('=');
                if (equal == std::string_view::npos || !equalsIgnoreCase(trim(parameter.substr(0, equal)), "protocol"))
                    continue;
                auto value = trim(parameter.substr(equal + 1));
                if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
                    value = value.substr(1, value.size() - 2);
                if (equalsIgnoreCase(value, "application/HTTP-SPNEGO-session-encrypted"))
                    fields["winrm_encrypted_envelope"] = "SPNEGO";
                else if (equalsIgnoreCase(value, "application/HTTP-Kerberos-session-encrypted"))
                    fields["winrm_encrypted_envelope"] = "Kerberos";
                else if (equalsIgnoreCase(value, "application/HTTP-CredSSP-session-encrypted"))
                    fields["winrm_encrypted_envelope"] = "CredSSP";
                break;
            }
        }
    }

    // Retain bounded public connection metadata, excluding targets, cookies, bodies, and credential values.
    fields[response ? "http_response_observed" : "http_request_observed"] = true;
    fields[response ? "http_response_versions" : "http_request_versions"] =
        Json::array({response ? first.substr(0, 8) : first.substr(first.size() - 8)});
    if (response)
    {
        fields["http_status_codes"] = Json::array({status});
        if (status == 101)
        {
            fields["http_upgrade_observed"] = true;
            if (!upgrade.empty() && upgrade.size() <= 128 &&
                upgrade.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._/, ") ==
                    std::string_view::npos)
                fields["http_upgrade_protocol"] = upgrade;
        }
    }
    else
    {
        fields["http_methods"] = Json::array({method});
        if (!host.empty() && host.size() <= 512 &&
            host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._:[]%") ==
                std::string_view::npos)
            fields["http_hosts"] = Json::array({host});
    }
    return true;
}

void UpgradeState::inspectXmpp(std::string_view element, int direction, bool server, Json& fields)
{
    // Only the TLS namespace on an XMPP negotiation element is evidence. Ignore stream identifiers and stanzas.
    constexpr std::string_view space = " \r\n\t";
    const auto name = element.substr(0, element.find_first_of(space));
    if (name != "starttls" && name != "proceed" && name != "failure")
        return;
    element.remove_prefix(name.size());
    auto skip = [&] { element.remove_prefix(std::min(element.size(), element.find_first_not_of(space))); };
    skip();
    if (!element.starts_with("xmlns"))
        return;
    element.remove_prefix(5);
    skip();
    if (element.empty() || element.front() != '=')
        return;
    element.remove_prefix(1);
    skip();
    if (element.empty() || (element.front() != '\'' && element.front() != '"'))
        return;
    const auto end = element.find(element.front(), 1);
    if (end == element.npos || element.substr(1, end - 1) != "urn:ietf:params:xml:ns:xmpp-tls")
        return;
    element.remove_prefix(end + 1);
    skip();
    if (!element.empty() && element != "/")
        return;

    if (name == "starttls" && server)
        fields["starttls_advertised"] = true;
    else if (name == "starttls")
    {
        requester = direction;
        fields["starttls_requested"] = true;
        fields["starttls_result"] = "Requested";
    }
    else if (server && requester == 1 - direction)
    {
        requester = -1;
        fields["starttls_result"] = name == "proceed" ? "Accepted" : "Rejected";
    }
    else
        return;
    fields["starttls_protocol"] = "XMPP";
}

void UpgradeState::inspect(Bytes bytes, CleartextProtocol protocol, int direction, bool server, Json& fields)
{
    const auto line = trim(view(bytes));
    const bool smtp = protocol == CleartextProtocol::Smtp, imap = protocol == CleartextProtocol::Imap;
    const bool pop = protocol == CleartextProtocol::Pop3;
    const auto space = line.find(' ');
    const auto command = imap && space != line.npos ? trim(line.substr(space + 1)) : line;
    auto record = [&]
    {
        fields["starttls_protocol"] = smtp ? "SMTP" : imap ? "IMAP" : pop ? "POP3" : "FTP";
    };

    // Only the opposite stream can answer an upgrade. IMAP replies must repeat the client's tag.
    if (server && requester == 1 - direction)
    {
        if (imap && (space == line.npos || line.substr(0, space) != tag))
            return;
        const bool accepted = smtp ? starts(line, "220 ") : imap ? starts(command, "OK ") :
            pop ? starts(line, "+OK") : starts(line, "234 ");
        const bool rejected = imap ? starts(command, "NO ") || starts(command, "BAD ") :
            pop ? starts(line, "-ERR") : line.size() >= 4 && (line[0] == '4' || line[0] == '5') && line[3] == ' ';
        if (accepted || rejected)
        {
            record();
            fields["starttls_result"] = accepted ? "Accepted" : "Rejected";
            requester = -1;
            tag.clear();
        }
        return;
    }
    if (server)
    {
        auto tokens = line;
        if (smtp && (starts(line, "250-") || starts(line, "250 ")))
            tokens.remove_prefix(4);
        else if (imap && starts(line, "* CAPABILITY "))
            tokens.remove_prefix(13);
        else if (!(pop && capabilities) && !(protocol == CleartextProtocol::Ftp && capabilities))
            return;
        if ((pop && line == ".") || (!pop && !imap && starts(line, "211 ")))
            capabilities = false;
        while (!tokens.empty())
        {
            const auto end = tokens.find(' ');
            if (equalsIgnoreCase(tokens.substr(0, end), pop ? "STLS" : "STARTTLS") ||
                (protocol == CleartextProtocol::Ftp && equalsIgnoreCase(tokens, "AUTH TLS")))
            {
                record();
                fields["starttls_advertised"] = true;
                offered = true;
                break;
            }
            if (!imap || end == tokens.npos)
                break;
            tokens = trim(tokens.substr(end + 1));
        }
        return;
    }
    if ((pop && equalsIgnoreCase(line, "CAPA")) ||
        (protocol == CleartextProtocol::Ftp && equalsIgnoreCase(line, "FEAT")))
        capabilities = true;
    if (equalsIgnoreCase(command, pop ? "STLS" : smtp || imap ? "STARTTLS" : "AUTH TLS") &&
        (!imap || (space > 0 && space <= 128)))
    {
        record();
        fields["starttls_requested"] = true;
        fields["starttls_result"] = "Requested";
        requester = direction;
        if (imap)
            tag = line.substr(0, space);
        offered = false;
    }
    else if (offered && (starts(command, "AUTH ") || starts(command, "LOGIN ") || starts(command, "USER ") ||
        starts(command, "PASS ") || starts(command, "MAIL FROM:") || equalsIgnoreCase(command, "QUIT") ||
        equalsIgnoreCase(command, "LOGOUT")))
    {
        record();
        fields["starttls_result"] = "Skipped";
        offered = false;
    }
}

bool parseMailLine(Bytes bytes, CleartextProtocol protocol, unsigned& authStep, Json& fields)
{
    const auto line = trim(view(bytes));
    if (line.empty() || line.size() > MaximumTextLine)
        return false;

    const auto plainField = protocol == CleartextProtocol::Smtp ? "smtp_auth_plain_observed" :
        protocol == CleartextProtocol::Imap ? "imap_auth_plain_observed" : "pop3_auth_plain_observed";

    // An AUTH LOGIN exchange can send the username inline or in the next client line; retain only its form.
    if (authStep)
    {
        if (line == "*")
        {
            authStep = 0;
            return true;
        }
        if (authStep == 3)
        {
            if (!plainCredentials(line))
                return false;
            fields[plainField] = true;
            authStep = 0;
            return true;
        }
        if (decodeBase64(line).empty())
            return false;
        if (authStep == 1)
            authStep = 2;
        else
        {
            fields[protocol == CleartextProtocol::Smtp ? "smtp_auth_login_observed" :
                plainField] = true;
            authStep = 0;
        }
        return true;
    }
    auto authPlain = [&](std::string_view argument)
    {
        const auto payload = trim(argument);
        if (payload.empty())
            authStep = 3;
        else if (plainCredentials(payload))
            fields[plainField] = true;
    };
    if (protocol == CleartextProtocol::Smtp)
    {
        if (starts(line, "AUTH PLAIN"))
            authPlain(line.substr(10));
        else if (starts(line, "AUTH LOGIN"))
        {
            const auto payload = trim(line.substr(10));
            authStep = payload.empty() ? 1 : !decodeBase64(payload).empty() ? 2 : 0;
        }
    }
    else if (protocol == CleartextProtocol::Imap)
    {
        const auto space = line.find(' ');
        if (space != std::string_view::npos)
        {
            const auto command = trim(line.substr(space + 1));
            if (starts(command, "LOGIN ") && hasArguments(command.substr(6), 2))
                fields["imap_plaintext_login_observed"] = true;
            else if (starts(command, "AUTHENTICATE PLAIN"))
                authPlain(command.substr(18));
        }
    }
    else if (protocol == CleartextProtocol::Pop3)
    {
        if (starts(line, "PASS ") && !trim(line.substr(5)).empty())
            fields["pop3_plaintext_password_observed"] = true;
        else if (starts(line, "AUTH PLAIN"))
            authPlain(line.substr(10));
    }
    else if (protocol == CleartextProtocol::Ftp && starts(line, "PASS ") && !trim(line.substr(5)).empty())
        fields["ftp_plaintext_password_observed"] = true;
    return true;
}
}
