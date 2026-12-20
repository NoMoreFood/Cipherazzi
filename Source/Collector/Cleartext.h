#pragma once

#include "Crypto.h"

namespace Cipherazzi
{
inline constexpr size_t MaximumTextLine = 8192;
inline constexpr size_t MaximumHttpHeaders = 32768;

inline constexpr uint16_t PortFtp = 21;
inline constexpr uint16_t PortSmtp = 25;
inline constexpr uint16_t PortPop3 = 110;
inline constexpr uint16_t PortImap = 143;
inline constexpr uint16_t PortSmtps = 465;
inline constexpr uint16_t PortSubmission = 587;
inline constexpr uint16_t PortFtps = 990;
inline constexpr uint16_t PortImaps = 993;
inline constexpr uint16_t PortPop3s = 995;

constexpr bool isCleartextServicePort(uint16_t port) noexcept
{
    return port == 5222 || port == 5269 || port == PortFtp || port == PortSmtp || port == PortPop3 || port == PortImap ||
        port == PortSmtps || port == PortSubmission || port == PortFtps || port == PortImaps || port == PortPop3s;
}

constexpr bool lowerTokenChar(unsigned char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
        std::string_view("!#$%&'*+-.^_`|~").contains(static_cast<char>(ch));
}

enum class HttpMethod : uint8_t { Other, Head, Connect };
inline constexpr std::string_view Http2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
inline constexpr size_t Http2HeaderBytes = 9, Http2SettingBytes = 6;
struct Http2Settings
{
    uint32_t headerTable{4096}, frameLimit{16384};
};
struct HttpStreamHeaders
{
    bool response, regular{}, pseudo{}, extended{};
    std::string method, scheme, authority, path;
    int status{};
    [[nodiscard]] bool add(std::string_view name, std::string_view value);
    [[nodiscard]] bool complete() const;
};
struct HttpState
{
    enum class Upgrade : uint8_t { None, Tunnel, Other } upgrade{};
    std::vector<HttpMethod> requests;
    int http2Client{-1};
    Http2Settings settings[2];
    std::vector<Http2Settings> pendingSettings[2];
    std::optional<Http2Settings> upgradeSettings;
};

enum class CleartextProtocol : uint8_t { None, Http, Smtp, Imap, Pop3, Ftp };

struct UpgradeState
{
    std::string tag;
    int requester{-1};
    bool offered{}, capabilities{};
    void inspect(Bytes bytes, CleartextProtocol protocol, int direction, bool server, Json& fields);
    void inspectXmpp(std::string_view element, int direction, bool server, Json& fields);
};

CleartextProtocol identifyCleartext(Bytes prefix, uint16_t servicePort);
int http1Status(std::string_view line);
[[nodiscard]] bool parseHttpRequestLine(std::string_view line, std::string_view& method, std::string_view& target);
[[nodiscard]] bool parseHttpField(std::string_view line, std::string_view& name, std::string_view& value);
[[nodiscard]] bool parseHttpChunkSize(std::string_view line, size_t& size);
[[nodiscard]] bool parseHttpContentLength(std::string_view value, size_t& length, bool& seen);
[[nodiscard]] bool parseHttpTransferEncoding(std::string_view value, bool& chunked);
[[nodiscard]] bool parseHttpHeaders(Bytes header, Json& fields, size_t& bodyLength, bool& chunked,
    bool& closeDelimited, HttpMethod responseTo = HttpMethod::Other, HttpState* state = nullptr);
[[nodiscard]] bool parseHttp2Settings(Bytes bytes, Http2Settings& settings);
[[nodiscard]] bool parseMailLine(Bytes line, CleartextProtocol protocol, unsigned& authStep, Json& fields);
}
