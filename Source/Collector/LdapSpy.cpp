#include "LdapSpy.h"

#include <algorithm>
#include <charconv>
#include <cstring>

namespace Cipherazzi
{
namespace LdapSpyDetail
{
constexpr GUID Provider{0x099614a5, 0x5dd7, 0x4788, {0x8b, 0xc9, 0xe2, 0x9f, 0x43, 0xdb, 0x28, 0xfc}};
constexpr auto ProviderName = "Microsoft-Windows-LDAP-Client";
// Search, write, SSL, connect, bind, and request tracking.
constexpr uint64_t Keywords = 0x1 | 0x2 | 0x20 | 0x100 | 0x80000 | 0x1000000;
constexpr uint16_t SearchEvent = 30;
constexpr size_t MaximumFieldChars = 2048;

void requireTrace(ULONG error, const char* operation)
{
    if (error != ERROR_SUCCESS)
        throw std::system_error(static_cast<int>(error), std::system_category(), operation);
}

bool printable(std::wstring_view value)
{
    return value.size() <= MaximumFieldChars && std::ranges::none_of(value, [](wchar_t ch)
    {
        return ch < L' ' || ch == L'\x7f';
    });
}

// Preserve assertion types and Boolean structure while replacing filter values.
std::string redactedFilter(std::wstring_view filter)
{
    constexpr auto Redacted = "[Redacted]";
    if (filter.empty())
        return {};
    if (!printable(filter) || filter.front() != L'(')
        return Redacted;
    std::wstring output;
    size_t depth = 0;
    for (size_t offset = 0; offset < filter.size();)
    {
        const auto token = filter[offset++];
        output += token;
        if (token == L')' && depth)
        {
            if (--depth == 0 && offset != filter.size())
                return Redacted;
            continue;
        }
        if (token != L'(' || offset == filter.size())
            return Redacted;
        ++depth;
        const auto next = filter[offset];
        if (next == L'&' || next == L'|' || next == L'!')
        {
            output += filter[offset++];
            continue;
        }

        // LDAP attribute descriptions and extensible match rules use this ASCII syntax.
        const auto equals = filter.find_first_of(L"=()", offset);
        if (equals == filter.npos || equals == offset || filter[equals] != L'=')
            return Redacted;
        const auto attribute = filter.substr(offset, equals - offset);
        if (!std::ranges::all_of(attribute, [](wchar_t ch)
        {
            return (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z') || (ch >= L'0' && ch <= L'9') ||
                std::wstring_view(L".-_;:~<>").find(ch) != std::wstring_view::npos;
        }))
            return Redacted;
        const auto value = equals + 1;
        offset = value;
        while (offset < filter.size() && filter[offset] != L')')
            offset += filter[offset] == L'\\' && offset + 1 < filter.size() ? 2 : 1;
        if (offset == filter.size())
            return Redacted;
        output += attribute;
        output += filter.substr(value, offset - value) == L"*" ? L"=*" : L"=[Redacted]";
    }
    return depth ? Redacted : utf8(output);
}

bool search(Bytes payload, DWORD pid, EndpointEvent& row, Json& detail)
{
    // Event 30 contains a scope, three UTF-16 strings, and the client PID from the provider manifest.
    if (payload.size() < 14)
        return false;
    const auto scope = little32(payload, 0);
    size_t offset = sizeof(uint32_t);
    std::array<std::wstring, 3> fields;
    for (auto& field : fields)
    {
        while (offset + sizeof(wchar_t) <= payload.size())
        {
            const auto ch = static_cast<wchar_t>(little16(payload, offset));
            offset += sizeof(wchar_t);
            if (!ch)
                break;
            if (field.size() <= MaximumFieldChars)
                field += ch;
        }
    }
    if (payload.size() - offset != sizeof(uint32_t) || little32(payload, offset) != pid)
        return false;

    constexpr std::array scopes{"Base", "One Level", "Subtree"};
    if (scope < scopes.size())
        detail["search_scope"] = scopes[scope];
    if (printable(fields[1]))
        detail["search_base"] = fields[1].empty() ? "Root DSE" : utf8(fields[1]);
    if (printable(fields[2]) && fields[2].find_first_not_of(
        L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.; *@+_") == std::wstring::npos)
        detail["requested_attributes"] = utf8(fields[2]);
    const auto filter = redactedFilter(fields[0]);
    detail["search_filter"] = filter;
    row.kind = "Search Request";
    row.result = filter.empty() ? "LDAP search requested" : filter;
    return true;
}

std::optional<uint32_t> numberAfter(std::string_view text, std::string_view marker, int base = 16)
{
    const auto position = text.find(marker);
    if (position == text.npos)
        return {};
    uint32_t value{};
    const auto result = std::from_chars(text.data() + position + marker.size(), text.data() + text.size(), value,
        base);
    return result.ec == std::errc{} ? std::optional(value) : std::nullopt;
}

// Allow only recognized operation summaries and numeric fields from the provider's free-form diagnostics.
bool diagnostic(uint16_t id, std::string_view message, EndpointEvent& row, Json& detail)
{
    if ((id == 1 && message.starts_with("ldap_search returned 0x")) ||
        (id == 20 && message.starts_with("ldap_bind returned 0x")))
    {
        const auto code = numberAfter(message, " returned 0x");
        if (!code)
            return false;
        row.kind = id == 1 ? "Search Result" : "Bind Result";
        row.result = *code ? "LDAP API returned " + std::to_string(*code) : "LDAP API reported success";
        detail["api_result_code"] = *code;
    }
    else if (id == 20 && message.starts_with("ldap_bind called for connection "))
    {
        row.kind = "Bind Request";
        row.result = "LDAP bind requested";
        if (const auto method = numberAfter(message, ". Method is 0x"))
            detail["bind_method_id"] = *method;
    }
    else if (id == 2)
    {
        constexpr std::pair<std::string_view, const char*> operations[]{
            {"ldap_add called ", "Add"}, {"ldap_modify called ", "Modify"}, {"ldap_delete called ", "Delete"},
            {"ldap_modrdn called ", "Modify DN"}, {"ldap_rename called ", "Modify DN"},
            {"ldap_compare called ", "Compare"}, {"ldap_extended_operation called ", "Extended Operation"}
        };
        const auto operation = std::ranges::find_if(operations,
            [&](const auto& item) { return message.starts_with(item.first); });
        if (operation == std::end(operations))
            return false;
        row.kind = operation->second;
        if (message.starts_with("ldap_extended_operation called ") &&
            message.contains(": OID is '1.3.6.1.4.1.1466.20037'."))
            row.kind = "StartTLS";
        row.result = row.kind + " requested";
    }
    else if (id == 9 && message.starts_with("ldap_init called with HostName '"))
    {
        const bool secure = message.contains(" Secure 1.");
        row.kind = secure ? "LDAPS" : "Connect";
        row.result = secure ? "LDAP connection initialized with TLS" : "LDAP connection initialized";
        constexpr std::string_view Prefix = "ldap_init called with HostName '";
        const auto quote = message.find('\'', Prefix.size());
        const auto peer = message.substr(Prefix.size(), quote - Prefix.size());
        if (quote != message.npos && peer.size() <= MaximumDnsNameLength &&
            peer.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.:[]_") == peer.npos)
            row.peer = peer;
        if (const auto port = numberAfter(message, " PortNumber ", 10); port && *port <= UINT16_MAX)
            row.port = static_cast<uint16_t>(*port);
    }
    else if (id == 9 && message.starts_with("ldap_set_option called ") &&
        message.contains(". Value is TRUE. Return Value is 0x0"))
    {
        if (message.contains(": Option is LDAP_OPT_ENCRYPT."))
        {
            row.kind = "SASL Sealing";
            row.result = "Client enabled the SASL sealing option";
        }
        else if (message.contains(": Option is LDAP_OPT_SSL."))
        {
            row.kind = "LDAPS";
            row.result = "Client enabled the TLS option";
        }
        else
            return false;
    }
    else if (id == 6 && message.starts_with("Creating Cryptstream object to handle signing/sealing"))
    {
        row.kind = "SASL Security Layer";
        row.result = "Client initialized SASL signing or sealing";
    }
    else if (id == 25 && message.starts_with("LdapBuffersToMessages received message type 0x"))
    {
        const auto type = numberAfter(message, " message type 0x");
        const auto messageId = numberAfter(message, " for msgid 0x");
        constexpr std::pair<uint32_t, const char*> responses[]{
            {0x61, "Bind Response"}, {0x64, "Search Entry"}, {0x65, "Search Done"}, {0x67, "Modify Response"},
            {0x69, "Add Response"}, {0x6b, "Delete Response"}, {0x6d, "Modify DN Response"},
            {0x6f, "Compare Response"}, {0x73, "Search Reference"}, {0x78, "Extended Response"},
            {0x79, "Intermediate Response"}
        };
        const auto response = type ? std::ranges::find(responses, *type, &std::pair<uint32_t, const char*>::first) :
            std::end(responses);
        if (!messageId || response == std::end(responses))
            return false;
        row.kind = response->second;
        row.result = "Message " + std::to_string(*messageId);
        detail["message_id"] = *messageId;
    }
    else
        return false;
    return true;
}
}
using namespace LdapSpyDetail;

LdapSpy::LdapSpy(Storage& storage, Counters& counters, uint32_t pid, uint64_t& sequence) :
    storage_(storage), counters_(counters), pid_(pid), sequence_(sequence)
{
    // Keep the original process instance available through ETW buffer delivery and PID reuse.
    target_.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid_));
    FileSecurity::require(bool(target_), "Open LDAP Spy target process");
    std::wstring path(MaximumExtendedPathChars, L'\0');
    auto length = static_cast<DWORD>(path.size());
    FILETIME created{}, exited{}, kernel{}, user{};
    FileSecurity::require(QueryFullProcessImageNameW(target_.get(), 0, path.data(), &length) &&
        GetProcessTimes(target_.get(), &created, &exited, &kernel, &user), "Identify LDAP Spy target process");
    path.resize(length);
    const auto image = std::filesystem::path(path).filename().wstring();
    startedUs_ = filetimeUs(created);
    image_ = utf8(image);

    try
    {
        // Windows checks this per-image setting when it initializes WinLDAP. Preserve existing settings.
        auto registry = L"SYSTEM\\CurrentControlSet\\Services\\ldap\\Tracing\\" + image;
        HKEY key{};
        DWORD disposition{};
        requireTrace(RegCreateKeyExW(HKEY_LOCAL_MACHINE, registry.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &key, &disposition), "Open LDAP client trace settings");
        const std::unique_ptr<std::remove_pointer_t<HKEY>, decltype(&RegCloseKey)> traceKey(key, RegCloseKey);
        bool detailed = true;
        if (disposition == REG_CREATED_NEW_KEY)
        {
            registryPath_ = std::move(registry);
            requireTrace(RegSetValueExW(key, L"PID", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&pid_), sizeof(pid_)),
                "Scope LDAP client diagnostics to the target PID");
        }
        else
        {
            DWORD configuredPid{}, size = sizeof(configuredPid);
            const auto error = RegGetValueW(key, nullptr, L"PID", RRF_RT_REG_DWORD, nullptr, &configuredPid, &size);
            detailed = error == ERROR_FILE_NOT_FOUND || (error == ERROR_SUCCESS && configuredPid == pid_);
        }

        // Collect only real-time operation events from this process. Raw byte and result-value keywords stay off.
        sessionName_ = L"Cipherazzi-LDAP-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
        properties_.resize(sizeof(EVENT_TRACE_PROPERTIES) + (sessionName_.size() + 1) * sizeof(wchar_t));
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(properties_.data());
        properties->Wnode.BufferSize = static_cast<ULONG>(properties_.size());
        properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        properties->Wnode.ClientContext = 2;
        properties->BufferSize = 64;
        properties->MinimumBuffers = 4;
        properties->MaximumBuffers = 32;
        properties->FlushTimer = 1;
        properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        TRACEHANDLE session{};
        requireTrace(StartTraceW(&session, sessionName_.c_str(), properties), "Start LDAP Spy ETW session");
        session_ = session;

        EVENT_FILTER_DESCRIPTOR filter{};
        filter.Ptr = reinterpret_cast<ULONGLONG>(&pid_);
        filter.Size = sizeof(pid_);
        filter.Type = EVENT_FILTER_TYPE_PID;
        ENABLE_TRACE_PARAMETERS parameters{};
        parameters.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        parameters.EnableFilterDesc = &filter;
        parameters.FilterDescCount = 1;
        requireTrace(EnableTraceEx2(session_, &Provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE,
            Keywords, 0, 0, &parameters), "Enable LDAP client ETW for the target PID");

        EVENT_TRACE_LOGFILEW logfile{};
        logfile.LoggerName = sessionName_.data();
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.EventRecordCallback = eventCallback;
        logfile.BufferCallback = bufferCallback;
        logfile.Context = this;
        trace_ = OpenTraceW(&logfile);
        FileSecurity::require(trace_ != INVALID_PROCESSTRACE_HANDLE, "Open LDAP Spy ETW session");
        if (targetExited())
            throw std::runtime_error("The LDAP Spy target exited before tracing began");

        EndpointEvent status;
        status.timestampUs = nowUs();
        status.kind = "Trace Started";
        status.result = "Listening for Windows LDAP client events";
        auto detail = Json::object();
        if (!detailed)
            detail["diagnostics"] = "Existing Windows LDAP trace settings may limit collection to search requests.";
        record(std::move(status), std::move(detail));
        thread_ = std::thread([this]
        {
            const auto error = ProcessTrace(&trace_, 1, nullptr, nullptr);
            if (error != ERROR_SUCCESS && error != ERROR_CANCELLED)
            {
                traceError_.store(error);
                ++counters_.telemetryLost;
            }
        });
    }
    catch (...)
    {
        stop();
        throw;
    }
}

LdapSpy::~LdapSpy() { stop(); }

void LdapSpy::check() const { requireTrace(traceError_.load(), "Consume LDAP Spy ETW events"); }

bool LdapSpy::targetExited() const { return WaitForSingleObject(target_.get(), 0) == WAIT_OBJECT_0; }

void LdapSpy::stop() noexcept
{
    // A normal stop flushes the final events before the journal finishes.
    bool closed = false;
    if (session_)
    {
        const auto error = ControlTraceW(session_, sessionName_.c_str(),
            reinterpret_cast<EVENT_TRACE_PROPERTIES*>(properties_.data()), EVENT_TRACE_CONTROL_STOP);
        session_ = 0;
        closed = error != ERROR_SUCCESS && trace_ != INVALID_PROCESSTRACE_HANDLE;
        if (closed)
            CloseTrace(trace_);
        if (error != ERROR_SUCCESS && error != ERROR_WMI_INSTANCE_NOT_FOUND)
            ++counters_.telemetryLost;
    }
    if (thread_.joinable())
        thread_.join();
    if (!closed && trace_ != INVALID_PROCESSTRACE_HANDLE)
        CloseTrace(trace_);
    trace_ = INVALID_PROCESSTRACE_HANDLE;
    if (!registryPath_.empty())
    {
        const auto error = RegDeleteKeyW(HKEY_LOCAL_MACHINE, registryPath_.c_str());
        if (error != ERROR_SUCCESS && error != ERROR_FILE_NOT_FOUND)
            ++counters_.telemetryLost;
        registryPath_.clear();
    }
}

ULONG WINAPI LdapSpy::bufferCallback(EVENT_TRACE_LOGFILEW* trace) noexcept
{
    auto& self = *static_cast<LdapSpy*>(trace->Context);
    if (trace->EventsLost > self.lost_)
    {
        self.counters_.telemetryLost += trace->EventsLost - self.lost_;
        self.lost_ = trace->EventsLost;
    }
    return TRUE;
}

void WINAPI LdapSpy::eventCallback(EVENT_RECORD* event) noexcept
{
    auto& self = *static_cast<LdapSpy*>(event->UserContext);
    try { self.event(*event); }
    catch (...) { ++self.counters_.telemetryLost; }
}

void LdapSpy::event(const EVENT_RECORD& event)
{
    const auto& header = event.EventHeader;
    if (header.ProviderId != Provider || header.ProcessId != pid_ || !event.UserData || !event.UserDataLength ||
        header.EventDescriptor.Version != 0)
        return;
    const auto timestamp = filetimeUs(header.TimeStamp.QuadPart);
    if (timestamp < startedUs_)
        return;
    if (targetExited())
    {
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!GetProcessTimes(target_.get(), &created, &exited, &kernel, &user) || timestamp > filetimeUs(exited))
            return;
    }

    const auto id = header.EventDescriptor.Id;
    const Bytes payload(static_cast<const uint8_t*>(event.UserData), event.UserDataLength);
    EndpointEvent row;
    row.timestampUs = timestamp;
    Json detail{{"etw_event_id", id}};
    if (id == SearchEvent)
    {
        if (!search(payload, pid_, row, detail))
            return;
    }
    else
    {
        const auto* message = reinterpret_cast<const char*>(payload.data());
        const auto* end = static_cast<const char*>(std::memchr(message, 0, payload.size()));
        if (!end || !diagnostic(id, {message, static_cast<size_t>(end - message)}, row, detail))
            return;
    }
    record(std::move(row), std::move(detail));
}

void LdapSpy::record(EndpointEvent row, Json detail)
{
    row.id = storage_.runId() + "-ldap-" + std::to_string(++sequence_);
    row.provider = ProviderName;
    row.protocol = "LDAP";
    row.pid = pid_;
    detail["ldap_process"] = image_;
    detail["process_started_us"] = startedUs_;
    row.detail = detail.dump();
    storage_.enqueue(std::move(row));
}
}
