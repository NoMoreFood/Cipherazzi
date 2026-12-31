#include "TestSupport.h"
#include "LdapSpy.h"
#include "SpyControl.h"
#include <chrono>
#include <thread>

namespace Cipherazzi::Tests
{
void spyCoverage()
{
    // Exercise the provider's binary search payload, including the PID and UTF-16 terminators.
    auto search = [](std::wstring_view filter)
    {
        Buffer bytes{2, 0, 0, 0};
        for (auto field : {filter, std::wstring_view(L"DC=example"), std::wstring_view(L"cn mail")})
        {
            const auto* data = reinterpret_cast<const uint8_t*>(field.data());
            bytes.insert(bytes.end(), data, data + field.size() * sizeof(wchar_t));
            bytes.insert(bytes.end(), {0, 0});
        }
        bytes.insert(bytes.end(), {42, 0, 0, 0});
        return bytes;
    };
    EndpointEvent row;
    auto detail = Json::object();
    auto payload = search(L"(&(cn=*)(|(mail=private\\29value)(uid:dn:=private)))");
    require(LdapSpyDetail::parse(30, payload, 42, row, detail) &&
        row.result == "(&(cn=*)(|(mail=[Redacted])(uid:dn:=[Redacted])))" &&
        detail.at("search_scope").string() == "Subtree" && detail.at("search_base").string() == "DC=example" &&
        detail.at("requested_attributes").string() == "cn mail" && !detail.dump().contains("private"),
        "LDAP search metadata lost its structure or exposed an assertion value");
    require(!LdapSpyDetail::parse(30, payload, 43, row, detail), "Accepted a different LDAP process");
    payload.pop_back();
    require(!LdapSpyDetail::parse(30, payload, 42, row, detail), "Accepted a truncated LDAP search");
    for (auto filter : {L"(cn=private", L"(cn=private)trailing", L"(invalid name=private)"})
        require(LdapSpyDetail::parse(30, search(filter), 42, row, detail) && row.result == "[Redacted]" &&
            !detail.dump().contains("private"), "Malformed LDAP filter disclosed raw text");

    // Only recognized summaries and numeric fields can leave the free-form diagnostics parser.
    auto diagnostic = [&](uint16_t id, std::string_view text)
    {
        row = {};
        detail = Json::object();
        return LdapSpyDetail::parse(id, {reinterpret_cast<const uint8_t*>(text.data()), text.size()}, 42, row, detail);
    };
    using namespace std::string_view_literals;
    require(diagnostic(20, "ldap_bind called for connection private. Method is 0x80\0"sv) &&
        row.kind == "Bind Request" && row.result == "LDAP bind requested" &&
        detail.at("bind_method_id").get<int>() == 128 && !detail.dump().contains("private"),
        "Bind diagnostics exposed unstructured data");
    require(!diagnostic(20, "ldap_bind returned 0x0") && !diagnostic(20, "unknown diagnostic private\0"sv) &&
        diagnostic(9, "ldap_init called with HostName 'unterminated\0"sv) && row.peer.empty(),
        "Accepted an unterminated field or unsupported diagnostic");

    // A failed activation, a delayed command and a target exit must not desynchronize the Viewer.
    SpyState state{.journal="live.db", .service=true};
    bool fail = true;
    uint32_t target{};
    auto apply = [&](const Json& request)
    {
        return state.handle(request, [](bool) {}, [&](uint32_t pid)
        {
            if (fail)
                throw std::runtime_error("Target unavailable");
            target = pid;
        });
    };
    auto rejected = [&](const Json& request)
    {
        try { apply(request); }
        catch (const std::exception&) { return true; }
        return false;
    };
    const Json enable{{"Action", "EnableLdap"}, {"Pid", 42}, {"Revision", 0}};
    require(rejected(enable) && rejected({{"Action", "EnableHttp"}, {"Revision", 0}}) &&
        !state.http && !state.ldapPid && !state.revision, "Unavailable spy sources changed live state");
    fail = false;
    require(apply(enable).at("LdapPid").get<int>() == 42 && target == 42 &&
        rejected({{"Action", "DisableLdap"}, {"Revision", 0}}) && target == 42,
        "A stale request stopped a newer LDAP trace");
    state.ldapStopped();
    require(rejected({{"Action", "EnableLdap"}, {"Pid", 1}, {"Revision", 1}}) &&
        !state.ldapPid && state.revision == 2, "LDAP termination did not invalidate pending requests");
}

void spyPipeCoverage()
{
    // Exercise the real administrative pipe, including a client that connects but never writes.
    const auto run = std::to_string(nowUs()) + "-" + std::to_string(GetCurrentProcessId()) + "-1";
    const auto name = L"\\\\.\\pipe\\Cipherazzi.Spy." + std::wstring(run.begin(), run.end());
    SpyControl control(run);
    SpyState state{.journal="live.db", .proxyAvailable=true};
    auto poll = [&]
    {
        control.poll([&](const Json& command) { return state.handle(command, [](bool) {}, [](uint32_t) {}); });
    };
    auto connect = [&]
    {
        poll();
        auto raw = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr);
        require(raw != INVALID_HANDLE_VALUE, "Cannot open the spy control pipe");
        return FileSecurity::Handle(raw, CloseHandle);
    };
    auto exchange = [&](std::string_view request)
    {
        auto client = connect();
        DWORD written{}, read{}, available{};
        require(WriteFile(client.get(), request.data(), static_cast<DWORD>(request.size()), &written, nullptr) &&
            written == request.size(), "Cannot submit a spy request");
        poll();
        std::array<char, 1024> reply;
        require(PeekNamedPipe(client.get(), nullptr, 0, nullptr, &available, nullptr) && available &&
            available <= reply.size() && ReadFile(client.get(), reply.data(), available, &read, nullptr) &&
            read == available, "Missing or incomplete spy reply");
        return Json::parse(std::string_view(reply.data(), read));
    };
    require(exchange(R"({"Action":"Status"})").at("Revision").get<int>() == 0 &&
        exchange(R"({"Action":"Status","Action":"EnableHttp"})").contains("Error") &&
        exchange(R"({"Action":"EnableHttp","Revision":0})").at("Http").get<bool>(),
        "Spy control did not recover from a rejected request");
    auto idle = connect();
    poll();
    std::this_thread::sleep_for(std::chrono::milliseconds(2100));
    poll();
    require(exchange(R"({"Action":"DisableHttp","Revision":0})").contains("Error") &&
        !exchange(R"({"Action":"DisableHttp","Revision":1})").at("Http").get<bool>(),
        "An idle client blocked the next spy control transaction");
}
}
