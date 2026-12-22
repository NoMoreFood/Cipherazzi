#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
#include <algorithm>
#include <charconv>
#include <chrono>
#include "Telemetry.h"
#include "Crypto.h"
#include "Processes.h"
#include <fstream>
#include <limits>
#include <unordered_map>

namespace Cipherazzi
{
namespace TelemetryDetail
{
using EventHandle = std::unique_ptr<std::remove_pointer_t<EVT_HANDLE>, decltype(&EvtClose)>;

// Reporters publish each file atomically, so one whose size changes while it is read is refused and retried.
std::string readReport(const std::filesystem::path& file, uintmax_t limit, const std::string& kind,
    const char* limitText)
{
    const auto size = std::filesystem::file_size(file);
    if (size > limit)
        throw std::runtime_error(kind + " exceeds " + limitText);
    std::ifstream input(file, std::ios::binary);
    if (!input)
        throw std::ios_base::failure(kind + " could not be opened");
    std::string text(static_cast<size_t>(size) + 1, '\0');
    input.read(text.data(), static_cast<std::streamsize>(text.size()));
    if (static_cast<uintmax_t>(input.gcount()) != size)
        throw std::ios_base::failure(kind + " changed during reading; publish JSON files atomically");
    text.resize(static_cast<size_t>(size));
    return text;
}

int64_t javaTimestamp(std::string_view value)
{
    // JFR JSON uses ISO timestamps; retain microseconds and the explicit offset.
    using namespace std::chrono;
    if (value.size() < 20 || value[4] != '-' || value[7] != '-' || value[10] != 'T' ||
        value[13] != ':' || value[16] != ':')
        throw std::runtime_error("Invalid JFR timestamp");
    auto number = [&](size_t at, size_t length = 2)
    {
        uint16_t result{};
        const auto end = value.data() + at + length;
        const auto parsed = std::from_chars(value.data() + at, end, result);
        if (parsed.ec != std::errc{} || parsed.ptr != end)
            throw std::runtime_error("Invalid JFR timestamp");
        return result;
    };
    const year_month_day date{year{number(0, 4)}, month{number(5)}, day{number(8)}};
    const auto hour = number(11), minute = number(14), second = number(17);
    if (!date.ok() || hour > 23 || minute > 59 || second > 59)
        throw std::runtime_error("Invalid JFR timestamp");

    // Widen the date before adding the time of day. A minute count can overflow before year 9999.
    const auto midnight = duration_cast<microseconds>(sys_days{date}.time_since_epoch());
    auto result = (midnight + hours{hour} + minutes{minute} + seconds{second}).count();
    size_t at = 19;
    if (value[at] == '.')
    {
        const auto start = ++at;
        int scale = 100000;
        while (at < value.size() && value[at] >= '0' && value[at] <= '9')
        {
            result += (value[at++] - '0') * scale;
            scale /= 10;
        }
        if (at == start || at - start > 9)
            throw std::runtime_error("Invalid JFR timestamp");
    }
    if (value.substr(at) != "Z")
    {
        if (value.size() - at != 6 || (value[at] != '+' && value[at] != '-') || value[at + 3] != ':')
            throw std::runtime_error("Invalid JFR timezone");
        const auto offsetMinutes = number(at + 4);
        const auto offset = (number(at + 1) * 60 + offsetMinutes) * MicrosecondsPerMinute;
        if (offsetMinutes > 59 || offset > 18 * 60 * MicrosecondsPerMinute)
            throw std::runtime_error("Invalid JFR timezone");
        result += value[at] == '+' ? -offset : offset;
    }
    if (result < 0 || result > MaximumTimestampUs)
        throw std::runtime_error("JFR timestamp out of range");
    return result;
}
}
using namespace TelemetryDetail;

static constexpr size_t MaximumJfrReportBytes = 16 * 1024 * 1024;
static constexpr size_t MaximumJfrEvents = 50000;
static constexpr size_t MaximumProcessNameLength = 256;
static constexpr size_t MaximumProcessPathLength = 4096;
static constexpr size_t MaximumShortFieldLength = 128;
static constexpr size_t MaximumModeLength = 64;
static constexpr size_t MaximumAlpnLength = 255;
static constexpr size_t MaximumCertificateChainLength = 16;
static constexpr size_t MaximumCertificateBase64Length = 350000;
static constexpr DWORD MaximumCertificateDerBytes = 262144;
static constexpr size_t MaximumCertificateChainBytes = 1024 * 1024;
static constexpr size_t MaximumSeenEventIds = 100000;
static constexpr size_t DirectoryScanBatchLimit = 1024;
static constexpr DWORD MaximumEventRenderBytes = 65536;
static constexpr DWORD MaximumEventMessageChars = 16384;
static constexpr uint16_t SchannelHandshakeSuccessEventId = 36880;
static constexpr uint16_t SchannelFatalAlertReceivedEventId = 36887;
static constexpr uint16_t SchannelFatalAlertGeneratedEventId = 36888;
static constexpr int DirectoryPollSlices = 10;
static constexpr auto DirectoryPollSliceDelay = std::chrono::milliseconds(100);

static void normalizeProviderJson(EndpointEvent& event, Json& detail, const Owner& owner);

size_t Telemetry::importJava(const std::filesystem::path& file, Storage& storage,
    const std::function<bool(const std::string&)>& accept, std::stop_token cancellation)
{
    const auto text = readReport(file, MaximumJfrReportBytes, "JFR export",
        "16 MiB; use a shorter recording window");
    auto document = Json::parse(text, 32);
    const uint32_t pid = document.value("pid", uint32_t{});
    const auto lifetime = document.value("process_started_us", Json(0));
    if (!lifetime.is_number_integer() || lifetime < 0 || lifetime > MaximumTimestampUs)
        throw std::runtime_error("JFR export contains an invalid process lifetime");
    const auto processStarted = lifetime.get<int64_t>();
    if (document.value("process_name", "").size() > MaximumProcessNameLength ||
        document.value("process_path", "").size() > MaximumProcessPathLength)
        throw std::runtime_error("JFR process identity exceeds the field limits");
    auto owner = pid ? Processes::describe(pid, processStarted, "JFR process lifetime") : Owner{};
    if (processStarted > 0 && owner.name.empty())
    {
        owner.pid = pid;
        owner.startedUs = processStarted;
        owner.name = document.value("process_name", "");
        owner.path = document.value("process_path", "");
    }
    const auto& events = document.at("recording").at("events");
    if (!events.is_array() || events.size() > MaximumJfrEvents)
        throw std::runtime_error("JFR export has too many events");
    size_t count = 0;
    for (const auto& item : events)
    {
        if (cancellation.stop_requested())
            break;
        const auto kind = item.value("type", "");
        if (kind != "jdk.TLSHandshake" && kind != "jdk.X509Certificate" && kind != "jdk.X509Validation")
            continue;
        const auto& values = item.at("values");
        EndpointEvent event;
        event.provider = "Java Flight Recorder";
        event.kind = kind;
        event.pid = pid;
        event.timestampUs = javaTimestamp(values.at("startTime").string());
        event.peer = values.value("peerHost", "");
        event.port = static_cast<uint16_t>(std::clamp(values.value("peerPort", 0), 0, 65535));
        event.protocol = values.value("protocolVersion", "");
        event.cipher = values.value("cipherSuite", "");
        if (values.contains("certificateId"))
            event.certificateId = values["certificateId"].dump();
        event.result = kind == "jdk.TLSHandshake" ? "Endpoint reported TLS handshake" :
            kind == "jdk.X509Validation" ? "JDK validation-chain event" : "JDK parsed certificate";
        event.detail = values.dump();
        const auto identity = kind + ":" + std::to_string(pid) + ":" + event.detail;
        event.id = sha256(Bytes(reinterpret_cast<const uint8_t*>(identity.data()), identity.size()));
        if (accept && !accept(event.id))
            continue;
        auto detail = values;
        normalizeProviderJson(event, detail, owner);
        storage.enqueue(std::move(event), true, cancellation);
        ++count;
    }
    return count;
}

void Telemetry::normalizeProvider(EndpointEvent& event, const Owner& owner)
{
    auto detail = Json::parse(event.detail);
    normalizeProviderJson(event, detail, owner);
}

static void normalizeProviderJson(EndpointEvent& event, Json& detail, const Owner& owner)
{
    const bool java = event.kind == "jdk.TLSHandshake";
    const bool windows = event.provider == "Schannel" &&
        (event.kind == "Event 36880" || event.kind == "Event 36887" || event.kind == "Event 36888");
    if (!java && !windows)
    {
        event.detail = detail.dump(true);
        return;
    }

    // Provider events retain unknown roles and sockets; diagnostics cannot imply peer verification.
    const auto fields = windows ? detail.value("fields", Json::object()) : detail;
    auto text = [&](const char* key) { return fields.contains(key) ? fields.at(key).is_string() ?
        fields.at(key).get<std::string>() : fields.at(key).dump() : std::string{}; };
    auto number = [&](const char* key)
    {
        const auto value = text(key);
        if (value.empty())
            return 0;
        size_t end = 0;
        try
        {
            const auto result = std::stoi(value, &end, value.starts_with("0x") ? 16 : 10);
            return end == value.size() && result >= 0 && result <= 65535 ? result : 0;
        }
        catch (const std::exception&) { return 0; }
    };
    auto report = std::make_shared<EndpointReport>();
    report->partial = true;
    const auto role = text("Type");
    report->roleKnown = windows && (_stricmp(role.c_str(), "client") == 0 || _stricmp(role.c_str(), "server") == 0);
    report->client = report->roleKnown && _stricmp(role.c_str(), "client") == 0;
    report->success = java || event.kind == "Event 36880";
    report->startedUs = std::max(int64_t{1}, event.timestampUs - DefaultFlowIdleUs);
    report->owner = owner.startedUs <= event.timestampUs ? owner : Owner{};
    report->processStartedUs = report->owner.startedUs;
    report->peerName = java ? text("peerHost") : text("TargetName");
    report->remote.port = static_cast<uint16_t>(java ? number("peerPort") : number("RemotePort"));
    const auto address = java ? report->peerName : text("RemoteAddress");
    report->remote.family = !address.contains(':') ? 4 : 6;
    if (InetPtonA(report->remote.family == 4 ? AF_INET : AF_INET6, address.c_str(), report->remote.address.data()) != 1)
        report->remote = {{}, report->remote.port, 4};
    auto protocol = java ? text("protocolVersion") : text("Protocol");
    for (const auto [name, version] : {std::pair{"TLSv1", Tls10Version}, {"TLSv1.0", Tls10Version},
        {"TLSv1.1", Tls11Version}, {"TLSv1.2", Tls12Version}, {"TLSv1.3", Tls13Version}, {"TLS 1.0", Tls10Version},
        {"TLS 1.1", Tls11Version}, {"TLS 1.2", Tls12Version}, {"TLS 1.3", Tls13Version}, {"SSLv3", Ssl30Version}})
        if (protocol == name)
            report->version = version;
    if (!java && !report->version && number("Protocol") >= Ssl30Version && number("Protocol") <= Tls13Version)
        report->version = number("Protocol");
    const auto cipher = java ? cipherId(text("cipherSuite")) : number("CipherSuite");
    report->cipher = std::max(0, cipher);
    detail["schema"] = "cipherazzi.provider/1";
    detail["transport"] = "TCP";
    detail["role"] = report->roleKnown ? report->client ? "client" : "server" : "unknown";
    detail["success"] = report->success;
    detail["tls_version"] = report->version;
    detail["cipher_id"] = report->cipher;
    detail["peer_name"] = report->peerName;
    detail["process_started_us"] = report->processStartedUs;
    detail["correlation"] = "Awaiting a unique provider, process-lifetime, peer, timing, and parameter match";
    detail["server_certificates"] = Json::array();
    detail["client_certificates"] = Json::array();
    event.protocol = report->version ? versionName(static_cast<uint16_t>(report->version)) : event.protocol;
    event.cipher = report->cipher ? cipherName(static_cast<uint16_t>(report->cipher)) : event.cipher;
    event.peer = report->peerName.empty() ? address : report->peerName;
    event.port = report->remote.port;
    event.detail = detail.dump();
    event.report = std::move(report);
}

size_t Telemetry::importEndpoint(const std::filesystem::path& file, Storage& storage,
    const std::function<bool(const std::string&)>& accept, std::stop_token cancellation)
{
    // Adapters publish public results atomically; missing socket identity never establishes a packet association.
    const auto text = readReport(file, MaximumEndpointReportBytes, "Endpoint report", "2 MiB");
    auto document = Json::parse(text, 16);
    const bool raw = document.at("schema") == "cipherazzi.raw/1";
    const bool vpn = document.at("schema") == "cipherazzi.vpn/1";
    if (!vpn && !raw && document.at("schema") != "cipherazzi.endpoint/1")
        throw std::runtime_error("Unsupported endpoint report schema");
    auto integer = [](const Json& value, int64_t minimum, int64_t maximum)
    {
        if (!value.is_number_integer() || (value.is_number_unsigned() &&
            value.get<uint64_t>() > static_cast<uint64_t>(maximum)))
            throw std::runtime_error("Endpoint report requires bounded integer fields");
        const auto result = value.get<int64_t>();
        if (result < minimum || result > maximum)
            throw std::runtime_error("Endpoint report requires bounded integer fields");
        return result;
    };
    // A VPN adapter describes its tunnel independently of any captured control packets.
    if (vpn)
    {
        const std::initializer_list<std::string_view> fields{"schema", "provider", "pid", "process_started_us",
            "timestamp_us", "protocol", "role", "peer", "transport", "authenticated", "data_cipher",
            "key_exchange", "key_bits", "control_tls", "control_cipher"};
        for (const auto& item : document.items())
            if (!std::ranges::contains(fields, item.first))
                throw std::runtime_error("VPN reports accept public operation fields only");
        auto name = [&](const char* field)
        {
            auto value = document.at(field).get<std::string>();
            if (value.empty() || value.size() > MaximumShortFieldLength ||
                std::ranges::any_of(value, [](unsigned char ch) { return ch < 32 || ch > 126; }))
                throw std::runtime_error("Invalid VPN metadata");
            return value;
        };
        EndpointEvent event;
        event.kind = "VPN endpoint";
        event.provider = name("provider");
        event.pid = static_cast<uint32_t>(integer(document.at("pid"), 1, std::numeric_limits<uint32_t>::max()));
        event.timestampUs = integer(document.at("timestamp_us"), 1, MaximumTimestampUs);
        const auto started = integer(document.at("process_started_us"), 1, event.timestampUs);
        const auto owner = Processes::describe(event.pid, started, "Endpoint process lifetime");
        const auto role = name("role"), transport = name("transport");
        event.protocol = name("protocol");
        event.peer = name("peer");
        const bool open = event.protocol == "OpenVPN";
        if ((!open && event.protocol != "IKEv2" && event.protocol != "WireGuard") ||
            (role != "client" && role != "server") || (transport != "UDP" && !(open && transport == "TCP")) ||
            (!open && (document.contains("control_tls") || document.contains("control_cipher"))))
            throw std::runtime_error("Invalid VPN protocol, role or transport");
        Json crypto{{"evidence_source", "Endpoint"}, {"transport", transport}, {"protocol", event.protocol}};
        const bool authenticated = document.at("authenticated").get<bool>();
        crypto["vpn_authentication"] = authenticated ? "Verified" : "Failed";
        event.result = authenticated ? "Endpoint reported VPN authentication" : "Endpoint reported VPN rejection";
        if (document.contains("data_cipher"))
        {
            event.cipher = name("data_cipher");
            crypto[open ? "vpn_data_cipher" : "encryption"] = event.cipher;
        }
        if (document.contains("key_exchange"))
            crypto[open ? "vpn_data_key_exchange" : "key_exchange"] = name("key_exchange");
        if (document.contains("key_bits"))
            crypto[open ? "vpn_data_key_bits" : "symmetric_key_bits"] = integer(document.at("key_bits"), 1, 65536);
        if (document.contains("control_tls"))
            crypto["openvpn_tls_version"] = name("control_tls");
        if (document.contains("control_cipher"))
            crypto["openvpn_tls"] = Json{{"selected_cipher", name("control_cipher")}};
        document["assessment"] = Json{{"first_us", event.timestampUs}, {"last_us", event.timestampUs},
            {"process", owner.name}, {"path", owner.path}, {"local_role", role == "client" ? "Client" : "Server"},
            {"server_name", role == "client" ? event.peer : "Unknown peer"}, {"tls_version", 0}, {"crypto", crypto}};
        document["correlation"] = "VPN endpoint assertion; no packet association asserted";
        event.detail = document.dump();
        event.id = sha256(Bytes(reinterpret_cast<const uint8_t*>(event.detail.data()), event.detail.size()));
        if (accept && !accept(event.id))
            return 0;
        storage.enqueue(std::move(event), true, cancellation);
        return 1;
    }
    auto report = std::make_shared<EndpointReport>();
    report->raw = raw;
    const auto transport = document.at("transport").get<std::string>();
    auto endpoint = [&](const Json& value, bool allowWildcard = false)
    {
        if (raw && (value.size() != 2 || !value.contains("address") || !value.contains("port")))
            throw std::runtime_error("Raw endpoint sockets accept addresses and ports only");
        Endpoint result;
        const auto address = value.at("address").get<std::string>();
        const auto port = integer(value.at("port"), 1, 65535);
        result.family = !address.contains(':') ? 4 : 6;
        if (port < 1 || port > 65535 || InetPtonA(result.family == 4 ? AF_INET : AF_INET6,
            address.c_str(), result.address.data()) != 1 ||
            (!allowWildcard && std::ranges::all_of(result.address, [](uint8_t byte) { return byte == 0; })))
            throw std::runtime_error("Endpoint report requires concrete IP addresses and ports");

        // Normalize dual-stack socket addresses to the IP family seen in captured packets.
        if (result.family == 6 && result.address[10] == 255 && result.address[11] == 255 &&
            std::ranges::all_of(Bytes(result.address).first(10), [](uint8_t byte) { return byte == 0; }))
        {
            std::copy_n(result.address.begin() + 12, 4, result.address.begin());
            std::fill(result.address.begin() + 4, result.address.end(), uint8_t{});
            result.family = 4;
            if (!allowWildcard && std::ranges::all_of(result.address, [](uint8_t byte) { return byte == 0; }))
                throw std::runtime_error("Endpoint report requires concrete IP addresses and ports");
        }
        result.port = static_cast<uint16_t>(port);
        return result;
    };
    if (document.contains("local")) report->local = endpoint(document.at("local"), !raw && transport == "QUIC");
    if (document.contains("remote")) report->remote = endpoint(document.at("remote"));
    const auto role = document.at("role").get<std::string>();
    const auto processScope = document.value("process_scope", "endpoint");
    if ((role != "client" && role != "server" && (raw || role != "unknown")) ||
        (raw ? transport != "TCP" && transport != "UDP" :
            transport != "TCP" && transport != "QUIC" && transport != "DTLS" && transport != "Unknown") ||
        (processScope != "endpoint" && processScope != "application") ||
        (raw && (!document.contains("local") || !document.contains("remote"))) ||
        (document.contains("local") && document.contains("remote") && report->local.family != report->remote.family))
        throw std::runtime_error("Invalid endpoint role or transport");
    report->roleKnown = role != "unknown";
    report->client = role == "client";
    report->quic = transport == "QUIC";
    report->udp = transport == "UDP" || transport == "DTLS";
    report->success = document.at("success").get<bool>();
    const auto observation = raw ? "operation" : document.value("observation", "handshake");
    report->connection = observation == "connection";
    if ((!raw && observation != "handshake" && !report->connection) ||
        (report->connection && (!report->success || document.contains("handshake_started_us"))))
        throw std::runtime_error("Invalid endpoint observation or handshake timing");

    // Keep public timestamps representable by the database viewers and leave room for correlation tolerances.
    report->processStartedUs = integer(document.at("process_started_us"), 1, MaximumTimestampUs);
    report->startedUs = report->connection ? 0 : integer(document.at(raw ?
        "operation_started_us" : "handshake_started_us"),
        1, MaximumTimestampUs);
    if (raw)
    {
        // Accept public operation metadata only; socket correlation never establishes the algorithm from ciphertext.
        const std::initializer_list<std::string_view> fields{"schema", "provider", "pid", "process_started_us",
            "operation_started_us", "timestamp_us", "local", "remote", "role", "transport", "success",
            "algorithm", "mode", "key_bits"};
        for (const auto& item : document.items())
            if (!std::ranges::contains(fields, item.first))
                throw std::runtime_error("Raw endpoint reports accept public operation fields only");
        report->algorithm = document.at("algorithm").get<std::string>();
        report->mode = document.at("mode").get<std::string>();
        report->keyBits = static_cast<int>(integer(document.at("key_bits"), 1, 65536));
        if (report->algorithm.empty() || report->algorithm.size() > MaximumShortFieldLength || report->mode.empty() ||
            report->mode.size() > MaximumModeLength || std::ranges::any_of(report->algorithm + report->mode,
            [](unsigned char value) { return value < 32 || value > 126; }))
            throw std::runtime_error("Invalid raw endpoint algorithm or mode");
    }
    report->version = static_cast<int>(integer(document.value("tls_version", Json(0)), 0, 65535));
    if (report->quic && report->version && report->version < Tls13Version)
        throw std::runtime_error("QUIC reports cannot select TLS versions older than TLS 1.3");
    if (transport == "DTLS")
    {
        report->dtlsVersion = static_cast<uint16_t>(report->version);
        report->version = report->version == Dtls10Version ? Tls11Version :
            report->version == Dtls12Version ? Tls12Version :
            report->version == Dtls13Version ? Tls13Version : 0;
        if (report->success && !report->version)
            throw std::runtime_error("DTLS reports require a supported DTLS wire version");
    }
    report->cipher = static_cast<int>(integer(document.value("cipher_id", Json(0)), 0, 65535));
    report->signature = static_cast<int>(integer(document.value("signature_scheme", Json(-1)), -1, 65535));
    report->localSignature = static_cast<int>(integer(
        document.value("local_signature_scheme", Json(-1)), -1, 65535));
    report->group = static_cast<int>(integer(document.value("group_id", Json(-1)), -1, 65535));
    report->peerVerified = document.contains("peer_verified") ? (document.at("peer_verified").get<bool>() ? 1 : 0) : -1;
    report->alpn = document.value("selected_alpn", "");
    if (!raw)
        report->peerName = document.value("server_name", "");
    report->quicId = document.value("quic_original_dcid", "");
    if (report->quicId.size() > QuicMaxConnectionIdLength * 2 || (report->quicId.size() & 1) ||
        report->quicId.find_first_not_of("0123456789abcdef") != std::string::npos)
        throw std::runtime_error("Invalid QUIC original destination connection ID");
    const bool localKnown = !std::ranges::all_of(report->local.address, [](uint8_t byte) { return byte == 0; });
    const bool remoteKnown = document.contains("remote");
    report->correlatable = !report->connection && localKnown && remoteKnown && report->roleKnown &&
        transport != "Unknown" && processScope == "endpoint" && (!report->quic || !report->quicId.empty());
    const auto errorCode = integer(document.value("error_code", Json(0)), INT32_MIN, INT32_MAX);
    const auto errorName = document.value("error_name", "");
    if (errorName.size() > MaximumShortFieldLength ||
        errorName.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != std::string::npos)
        throw std::runtime_error("Invalid public endpoint error name");
    EndpointEvent event;
    event.provider = document.at("provider").get<std::string>();
    event.kind = raw ? "Raw encryption operation" : report->connection ? "TLS connection" : "TLS handshake";
    event.pid = static_cast<uint32_t>(integer(document.at("pid"), 1, std::numeric_limits<uint32_t>::max()));
    if (document.value("process_name", "").size() > MaximumProcessNameLength ||
        document.value("process_path", "").size() > MaximumProcessPathLength)
        throw std::runtime_error("Endpoint process identity exceeds the field limits");
    report->owner = Processes::describe(event.pid, report->processStartedUs, "Endpoint process lifetime");
    if (report->owner.name.empty())
    {
        report->owner.name = document.value("process_name", "");
        report->owner.path = document.value("process_path", "");
    }
    event.timestampUs = integer(document.at("timestamp_us"), 1, MaximumTimestampUs);
    if (!event.pid || event.provider.empty() || event.provider.size() > MaximumShortFieldLength ||
        report->alpn.size() > MaximumAlpnLength || report->peerName.size() > MaximumDnsNameLength ||
        std::ranges::any_of(report->peerName, [](unsigned char value) { return value <= 32 || value == 127; }) ||
        report->processStartedUs > event.timestampUs || (!report->connection &&
            (report->processStartedUs > report->startedUs || report->startedUs > event.timestampUs ||
                event.timestampUs - report->startedUs > DefaultFlowIdleUs)) ||
        (!raw && report->success && ((!report->version && !report->quic) || !report->cipher)))
        throw std::runtime_error("Invalid endpoint process, timing, or negotiated parameters");
    event.peer = remoteKnown ? report->remote.text() : report->peerName;
    event.port = report->remote.port;
    event.protocol = raw ? "Raw cryptography" : report->dtlsVersion ? versionName(report->dtlsVersion) :
        report->udp ? "DTLS" : report->version ? versionName(static_cast<uint16_t>(report->version)) :
        report->quic ? "QUIC" : "TLS";
    event.cipher = raw ? report->algorithm + " " + std::to_string(report->keyBits) + " " + report->mode :
        report->cipher ? cipherName(static_cast<uint16_t>(report->cipher)) : "";
    event.result = raw ? (report->success ? "Endpoint reported encryption" : "Endpoint reported encryption failure") :
        report->connection ? "Endpoint observed established TLS connection" :
        report->success ? "Endpoint reported handshake completion" : "Endpoint reported handshake failure";
    if (!report->success && !errorName.empty()) event.result += ": " + errorName;
    Json detail{
        {"schema", "cipherazzi.endpoint/1"}, {"transport", transport}, {"role", role}, {"process_scope", processScope},
        {"process_role", processScope == "application" ? "unknown" : role},
        {"local_address", localKnown ? report->local.text() : ""}, {"local_port", report->local.port},
        {"remote_address", remoteKnown ? report->remote.text() : ""}, {"remote_port", report->remote.port},
        {"process_started_us", report->processStartedUs}, {"handshake_started_us", report->startedUs},
        {"timestamp_us", event.timestampUs}, {"success", report->success}, {"tls_version", report->version},
        {"dtls_version", report->dtlsVersion},
        {"quic_original_dcid", report->quicId}, {"cipher_id", report->cipher},
        {"signature_scheme", report->signature}, {"local_signature_scheme", report->localSignature},
        {"group_id", report->group},
        {"peer_verified", report->peerVerified}, {"selected_alpn", report->alpn},
        {"correlation", report->correlatable ? "Awaiting exact socket and process-lifetime match" :
            report->connection ? "Handshake timing unavailable; no packet association asserted" :
            report->quic ? "QUIC source address or original connection ID unavailable; no packet association asserted" :
            "Socket, transport, or socket-process identity unavailable; no packet association asserted"},
        {"server_certificates", Json::array()}, {"client_certificates", Json::array()}
    };
    if (!localKnown && document.contains("local"))
        detail["local_binding_address"] = report->local.text();
    if (document.contains("error_code")) detail["error_code"] = errorCode;
    if (!errorName.empty()) detail["error_name"] = errorName;
    if (raw)
    {
        detail["schema"] = "cipherazzi.raw/1";
        detail["operation_started_us"] = report->startedUs;
        detail["algorithm"] = report->algorithm;
        detail["mode"] = report->mode;
        detail["key_bits"] = report->keyBits;
        for (const auto* field : {"handshake_started_us", "tls_version", "cipher_id", "signature_scheme",
            "local_signature_scheme", "group_id", "peer_verified", "selected_alpn", "quic_original_dcid"})
            detail.erase(field);
    }
    else
    {
        detail["observation"] = observation;
        if (report->connection) detail["handshake_started_us"] = nullptr;
        detail["peer_name"] = report->peerName;
        if (document.contains("session_resumed"))
            detail["session_resumed"] = document.at("session_resumed").get<bool>();
    }
    size_t certificateBytes = 0;
    for (const auto [chain, field, reference] : {
        std::tuple{&report->serverCertificates, "server_certificates_der", "server_certificates"},
        std::tuple{&report->clientCertificates, "client_certificates_der", "client_certificates"}})
    {
        if (!document.contains(field))
            continue;
        const auto& certificates = document.at(field);
        if (!certificates.is_array() || certificates.size() > MaximumCertificateChainLength)
            throw std::runtime_error("Endpoint certificate chain exceeds the limit");
        for (const auto& certificate : certificates)
        {
            const auto encoded = certificate.get<std::string>();
            DWORD length = 0;
            if (encoded.size() > MaximumCertificateBase64Length ||
                !CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()),
                CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, nullptr, &length, nullptr, nullptr) ||
                !length || length > MaximumCertificateDerBytes ||
                certificateBytes + length > MaximumCertificateChainBytes)
                throw std::runtime_error("Invalid or oversized endpoint certificate");
            auto der = std::make_shared<std::vector<uint8_t>>(length);
            if (!CryptStringToBinaryA(encoded.data(), static_cast<DWORD>(encoded.size()),
                CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, der->data(), &length, nullptr, nullptr))
                throw std::runtime_error("Invalid endpoint certificate encoding");
            certificateBytes += length;
            detail[reference].push_back(sha256(*der));
            chain->push_back(std::move(der));
        }
    }
    event.detail = detail.dump();
    const auto identity = event.provider + ":" + std::to_string(event.pid) + ":" + event.detail;
    event.id = sha256(Bytes(reinterpret_cast<const uint8_t*>(identity.data()), identity.size()));
    event.report = std::move(report);
    if (accept && !accept(event.id))
        return 0;
    storage.enqueue(std::move(event), true, cancellation);
    return 1;
}

void Telemetry::report(std::string provider, std::string result)
{
    EndpointEvent event;
    event.provider = std::move(provider);
    event.kind = "Source status";
    event.result = std::move(result);
    event.timestampUs = nowUs();
    event.id = std::to_string(event.timestampUs) + "-" + std::to_string(GetCurrentProcessId()) + "-" + event.provider;
    event.detail = "{}";
    storage_.enqueue(std::move(event));
}

Telemetry::Telemetry(Storage& storage, Counters& counters, bool schannel, std::filesystem::path javaDirectory,
    std::filesystem::path endpointDirectory) :
    storage_(storage), counters_(counters)
{
    if (!javaDirectory.empty() && !std::filesystem::is_directory(javaDirectory))
        throw std::runtime_error("The Java telemetry directory does not exist");
    if (!endpointDirectory.empty() && !std::filesystem::is_directory(endpointDirectory))
        throw std::runtime_error("The endpoint report directory does not exist");

    // Subscribe without changing machine-wide event logging settings.
    if (schannel)
    {
        for (const auto* channel : {L"System", L"Microsoft-Windows-CAPI2/Operational",
            L"Microsoft-Windows-SMBClient/Connectivity"})
        {
            const bool smb = std::wstring_view(channel) == L"Microsoft-Windows-SMBClient/Connectivity";
            const auto query = std::wstring_view(channel) == L"System" ?
                L"*[System[Provider[@Name='Schannel']]]" : smb ? L"*[System[EventID=30832]]" : L"*";
            auto subscription = EvtSubscribe(nullptr, nullptr, channel, query, nullptr, this,
                eventCallback, EvtSubscribeToFutureEvents);
            if (subscription)
            {
                subscriptions_.emplace_back(subscription, EvtClose);
                report("Windows events", "Subscribed: " + utf8(channel) + "; channel settings determine coverage");
            }
            else
            {
                const auto error = GetLastError();
                if (!smb || error != ERROR_EVT_CHANNEL_NOT_FOUND)
                    ++counters_.telemetryLost;
                report("Windows events", "Subscription unavailable: " + utf8(channel) +
                    " (error " + std::to_string(error) + ")");
            }
        }
    }
    if (javaDirectory.empty() && endpointDirectory.empty())
        return;
    thread_ = std::jthread([this, javaDirectory = std::move(javaDirectory),
        endpointDirectory = std::move(endpointDirectory)](std::stop_token cancellation)
    {
        // Each completed directory pass replaces the record of files already read, so removed files leave it
        // and files that remain are not read again. Names are kept as hashes; the bound matches the largest
        // directory an adapter retains.
        using Files = std::unordered_map<size_t, std::filesystem::file_time_type>;
        constexpr size_t FileLimit = 65536;
        std::array<Files, 2> known, visited;
        std::unordered_set<std::string> seen;
        std::deque<std::string> order;
        auto accept = [&](const std::string& id)
        {
            if (cancellation.stop_requested() || seen.contains(id))
                return false;
            if (order.size() >= MaximumSeenEventIds)
            {
                seen.erase(order.front());
                order.pop_front();
            }
            seen.insert(id);
            order.push_back(id);
            return true;
        };
        if (!javaDirectory.empty())
            report("Java Flight Recorder", "Watching atomic JFR JSON exports");
        if (!endpointDirectory.empty())
            report("Endpoint adapters", "Watching public endpoint reports; exact matching required");
        const std::array directories{javaDirectory, endpointDirectory};
        std::array<std::filesystem::directory_iterator, 2> scans;
        const std::filesystem::directory_iterator end;
        while (!cancellation.stop_requested())
        {
            for (size_t index = 0; index < directories.size(); ++index)
            {
                const auto& directory = directories[index];
                auto& scan = scans[index];
                if (directory.empty())
                    continue;
                try
                {
                    // Resume bounded scans so large directories and unrelated files cannot starve later reports.
                    if (scan == end)
                        scan = std::filesystem::directory_iterator(directory);
                    for (size_t count = 0;
                        scan != end && count < DirectoryScanBatchLimit && !cancellation.stop_requested(); ++count)
                    {
                        const auto entry = *scan;
                        ++scan;
                        if (entry.path().extension() != L".json")
                            continue;
                        const auto name = std::hash<std::wstring>{}(entry.path().filename().native());
                        std::optional<std::filesystem::file_time_type> timestamp;
                        try
                        {
                            if (!entry.is_regular_file())
                                continue;
                            timestamp = entry.last_write_time();
                            const auto previous = known[index].find(name);
                            if (previous == known[index].end() || previous->second != *timestamp)
                            {
                                if (directory == endpointDirectory)
                                    importEndpoint(entry.path(), storage_, accept, cancellation);
                                else
                                    importJava(entry.path(), storage_, accept, cancellation);
                            }
                        }
                        catch (const std::exception& error)
                        {
                            if (dynamic_cast<const std::system_error*>(&error))
                                timestamp.reset();
                            ++counters_.telemetryLost;
                            report(directory == endpointDirectory ? "Endpoint adapters" : "Java Flight Recorder",
                                error.what());
                        }
                        if (timestamp && visited[index].size() < FileLimit)
                            visited[index][name] = *timestamp;
                    }
                    if (scan == end)
                        known[index] = std::exchange(visited[index], {});
                }
                catch (const std::exception& error)
                {
                    // Keep what the interrupted pass read; the next pass starts from the beginning.
                    for (const auto& [name, timestamp] : visited[index])
                        known[index][name] = timestamp;
                    visited[index].clear();
                    scan = {};
                    ++counters_.telemetryLost;
                    report("Endpoint telemetry", error.what());
                }
            }
            for (int wait = 0; wait < DirectoryPollSlices && !cancellation.stop_requested(); ++wait)
                std::this_thread::sleep_for(DirectoryPollSliceDelay);
        }
    });
}

DWORD WINAPI Telemetry::eventCallback(EVT_SUBSCRIBE_NOTIFY_ACTION action, void* context, EVT_HANDLE event)
{
    auto& self = *static_cast<Telemetry*>(context);
    if (action == EvtSubscribeActionError)
    {
        ++self.counters_.telemetryLost;
        return ERROR_SUCCESS;
    }
    try { self.event(event); }
    catch (...) { ++self.counters_.telemetryLost; }
    return ERROR_SUCCESS;
}

void Telemetry::event(EVT_HANDLE event)
{
    EventHandle context(EvtCreateRenderContext(0, nullptr, EvtRenderContextSystem), EvtClose);
    DWORD bytes = 0, count = 0;
    EvtRender(context.get(), event, EvtRenderEventValues, 0, nullptr, &bytes, &count);
    if (bytes == 0 || bytes > MaximumEventRenderBytes)
        throw std::runtime_error("Invalid event metadata size");
    std::vector<BYTE> buffer(bytes);
    if (!EvtRender(context.get(), event, EvtRenderEventValues, bytes, buffer.data(), &bytes, &count))
        throw std::runtime_error("Could not read event metadata");
    const auto* values = reinterpret_cast<const EVT_VARIANT*>(buffer.data());
    if (count <= EvtSystemProcessID)
        return;
    EndpointEvent row;
    row.provider = utf8(values[EvtSystemProviderName].StringVal);
    const auto id = values[EvtSystemEventID].UInt16Val;
    row.kind = "Event " + std::to_string(id);
    row.pid = values[EvtSystemProcessID].Type == EvtVarTypeNull ? 0 : values[EvtSystemProcessID].UInt32Val;
    row.timestampUs = filetimeUs(values[EvtSystemTimeCreated].FileTimeVal);
    row.result = row.provider == "Schannel" && id == SchannelHandshakeSuccessEventId ?
        "Endpoint confirmed handshake completion" :
        row.provider == "Schannel" &&
            (id == SchannelFatalAlertReceivedEventId || id == SchannelFatalAlertGeneratedEventId) ?
        "Endpoint reported fatal TLS alert" :
        "Provider diagnostic; inspect event details";
    row.id = row.provider + "-" + std::to_string(values[EvtSystemEventRecordId].UInt64Val) + "-" +
        std::to_string(row.timestampUs);
    if (row.provider == "Microsoft-Windows-SMBClient" && id == 30832)
    {
        // Keep the server name without logging share paths, certificate identifiers or the raw event XML.
        const wchar_t* server = L"Event/EventData/Data[@Name='ServerName']";
        EventHandle fields(EvtCreateRenderContext(1, &server, EvtRenderContextValues), EvtClose);
        alignas(EVT_VARIANT) BYTE data[sizeof(EVT_VARIANT) + (MaximumDnsNameLength + 3) * sizeof(wchar_t)]{};
        if (fields && EvtRender(fields.get(), event, EvtRenderEventValues, sizeof(data), data, &bytes, &count) &&
            count == 1)
        {
            const auto& value = *reinterpret_cast<const EVT_VARIANT*>(data);
            if (value.Type == EvtVarTypeString && value.StringVal)
            {
                std::wstring_view name(value.StringVal);
                if (name.starts_with(L"\\\\"))
                    name.remove_prefix(2);
                if (name.size() <= MaximumDnsNameLength && name.find_first_of(L"\\/\r\n") == name.npos)
                    row.peer = utf8(name);
            }
        }
        row.protocol = "SMB over QUIC";
        row.result = "Windows SMB client reported a QUIC connection";
        row.detail = Json{{"transport", "QUIC"}, {"correlation", "Standalone Windows client event"}}.dump();
        storage_.enqueue(std::move(row));
        return;
    }
    EvtRender(nullptr, event, EvtRenderEventXml, 0, nullptr, &bytes, &count);
    if (bytes > MaximumEventRenderBytes)
        throw std::runtime_error("Event XML exceeds the metadata limit");
    std::wstring xml(bytes / sizeof(wchar_t), L'\0');
    if (bytes && EvtRender(nullptr, event, EvtRenderEventXml, bytes, xml.data(), &bytes, &count))
        xml.resize(wcsnlen_s(xml.data(), xml.size()));
    else
        xml.clear();
    EventHandle publisher(EvtOpenPublisherMetadata(nullptr, values[EvtSystemProviderName].StringVal,
        nullptr, 0, 0), EvtClose);
    DWORD length = 0;
    EvtFormatMessage(publisher.get(), event, 0, 0, nullptr, EvtFormatMessageEvent, 0, nullptr, &length);
    std::wstring message(std::min<DWORD>(length, MaximumEventMessageChars), L'\0');
    if (!message.empty() && EvtFormatMessage(publisher.get(), event, 0, 0, nullptr, EvtFormatMessageEvent,
        static_cast<DWORD>(message.size()), message.data(), &length))
        message.resize(wcsnlen_s(message.data(), message.size()));
    else
        message.clear();
    Json detail{{"message", utf8(message)}, {"xml", utf8(xml)},
        {"correlation", "Provider event; no packet connection association asserted"},
        {"pid_evidence", "Windows event emitting process"}};
    if (row.provider == "Schannel")
    {
        // Read named event fields through the provider's rendered values instead of parsing display text.
        constexpr const wchar_t* names[]{L"Protocol", L"CipherSuite", L"RemoteAddress", L"RemotePort", L"TargetName",
            L"Type", L"CallerProcessId"};
        std::vector<std::wstring> queries;
        std::vector<const wchar_t*> paths;
        for (const auto* name : names)
            queries.push_back(std::wstring(L"Event/EventData/Data[@Name='") + name + L"']");
        for (const auto& query : queries)
            paths.push_back(query.c_str());
        EventHandle fieldsContext(EvtCreateRenderContext(static_cast<DWORD>(paths.size()), paths.data(),
            EvtRenderContextValues), EvtClose);
        bytes = count = 0;
        if (fieldsContext)
            EvtRender(fieldsContext.get(), event, EvtRenderEventValues, 0, nullptr, &bytes, &count);
        if (bytes && bytes <= MaximumEventRenderBytes)
        {
            std::vector<BYTE> fields(bytes);
            if (EvtRender(fieldsContext.get(), event, EvtRenderEventValues, bytes, fields.data(), &bytes, &count))
            {
                const auto* rendered = reinterpret_cast<const EVT_VARIANT*>(fields.data());
                detail["fields"] = Json::object();
                for (size_t index = 0; index < std::min<size_t>(count, std::size(names)); ++index)
                {
                    const auto& field = rendered[index];
                    if (field.Type == EvtVarTypeString && field.StringVal)
                        detail["fields"][utf8(names[index])] = utf8(field.StringVal);
                    else if (field.Type == EvtVarTypeUInt16)
                        detail["fields"][utf8(names[index])] = field.UInt16Val;
                    else if (field.Type == EvtVarTypeUInt32 || field.Type == EvtVarTypeHexInt32)
                        detail["fields"][utf8(names[index])] = field.UInt32Val;
                }
            }
        }
        if (detail.contains("fields") && detail["fields"].contains("CallerProcessId"))
        {
            const auto& caller = detail["fields"]["CallerProcessId"];
            if (caller.is_number_unsigned())
                row.pid = caller.get<uint32_t>();
            else if (caller.is_string())
            {
                try { row.pid = static_cast<uint32_t>(std::stoul(caller.get<std::string>())); }
                catch (const std::exception&) {}
            }
        }
        auto owner = row.pid ? Processes::describe(row.pid, 0, "Windows event process lifetime") : Owner{};
        normalizeProviderJson(row, detail, owner);
    }
    else
        row.detail = detail.dump(true);
    storage_.enqueue(std::move(row));
}

Telemetry::~Telemetry() { stop(); }

void Telemetry::stop()
{
    thread_.request_stop();
    subscriptions_.clear();
    if (thread_.joinable())
        thread_.join();
}
}
