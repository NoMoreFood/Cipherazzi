#include "../../Source/Shared/FileSecurity.h"
#include "TestSupport.h"
#include <fstream>
#include <string>
#include <vector>

namespace Cipherazzi::Tests
{
void installationDirectoryCoverage()
{
    // Exercise CLI and MSI permission repair with an existing user-owned journal.
    const auto directory = std::filesystem::temp_directory_path() /
        (L"Cipherazzi-installation-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64()));
    std::filesystem::create_directory(directory);
    const auto journal = directory / L"capture.db";
    std::ofstream(journal) << "Existing journal";
    HANDLE rawToken = nullptr;
    require(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &rawToken),
        "Read test identity");
    std::unique_ptr<void, decltype(&CloseHandle)> token(rawToken, CloseHandle);
    DWORD size = 0;
    GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> user(size);
    require(GetTokenInformation(token.get(), TokenUser, user.data(), size, &size), "Read test user");
    auto owner = reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    const bool system = IsWellKnownSid(owner, WinLocalSystemSid);
    alignas(DWORD) BYTE serviceSid[SECURITY_MAX_SID_SIZE]{};
    TOKEN_PRIVILEGES restore{};
    if (system)
    {
        // Local System is a trusted owner. Use a non-administrative account for the existing journal.
        DWORD sidSize = sizeof(serviceSid);
        require(CreateWellKnownSid(WinLocalServiceSid, nullptr, serviceSid, &sidSize) &&
            LookupPrivilegeValueW(nullptr, SE_RESTORE_NAME, &restore.Privileges[0].Luid), "Prepare test owner");
        restore.PrivilegeCount = 1;
        restore.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        owner = serviceSid;
    }
    auto assignOwner = [&](const std::filesystem::path& path)
    {
        TOKEN_PRIVILEGES previous{};
        DWORD returned{};
        if (system)
            require(AdjustTokenPrivileges(token.get(), FALSE, &restore, sizeof(previous), &previous, &returned) &&
                GetLastError() == ERROR_SUCCESS, "Enable fixture ownership assignment");
        const auto result = SetNamedSecurityInfoW(const_cast<PWSTR>(path.c_str()), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION, owner, nullptr, nullptr, nullptr);
        if (system)
            require(AdjustTokenPrivileges(token.get(), FALSE, &previous, 0, nullptr, nullptr),
                "Restore test token privileges");
        require(result == ERROR_SUCCESS, "Assign untrusted journal ownership");
    };
    assignOwner(directory);
    assignOwner(journal);
    auto rejected = [&]
    {
        try { FileSecurity::prepareJournalDirectory(directory); }
        catch (const std::runtime_error&) { return true; }
        return false;
    };
    if (!FileSecurity::administrator())
        require(rejected(), "Service installation accepted an unelevated caller");
    else
    {
        // Protected files ignore changes to the parent. Repair both stores without altering their contents.
        const auto nested = directory / L"HttpSpy";
        const auto store = nested / L"capture.db";
        const auto sidecar = directory / L"capture.db-wal";
        std::filesystem::create_directory(nested);
        std::ofstream(store) << "Private store";
        std::ofstream(sidecar) << "Sidecar";
        assignOwner(nested);
        assignOwner(store);
        for (const auto& path : {journal, store})
            FileSecurity::applyDacl(path, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)");
        FileSecurity::applyDacl(sidecar, L"D:P(A;;FA;;;LS)");
        FileSecurity::prepareJournalDirectory(directory / L"");
        FileSecurity::prepareJournalDirectory(directory);
        for (const auto& path : {directory, journal, sidecar, nested, store})
        {
            FileSecurity::requireAdministrativeOwner(path);
            FileSecurity::requireAdministrativeWrites(path);
        }
        std::string contents;
        std::getline(std::ifstream(store), contents);
        require(contents == "Private store", "Permission repair changed the private store");
        std::getline(std::ifstream(sidecar), contents);
        require(contents == "Sidecar", "Permission repair changed the journal sidecar");

        // Compare the owner and permissions of a linked file outside the journal before and after setup.
        auto security = [](const std::filesystem::path& path)
        {
            constexpr auto flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            DWORD bytes = 0;
            GetFileSecurityW(path.c_str(), flags, nullptr, 0, &bytes);
            std::vector<unsigned char> data(bytes);
            require(GetFileSecurityW(path.c_str(), flags, data.data(), bytes, &bytes), "Read external permissions");
            return data;
        };
        const auto link = nested / L"link.db";
        auto outside = directory;
        outside += L".db";
        std::ofstream(outside) << "External file";
        assignOwner(outside);
        const auto before = security(outside);
        std::filesystem::create_hard_link(outside, link);
        require(rejected(), "Installation accepted a hard-linked journal");
        std::filesystem::remove(link);
        if (CreateSymbolicLinkW(link.c_str(), outside.c_str(), SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE))
        {
            require(rejected(), "Installation accepted a journal reparse point");
            std::filesystem::remove(link);
        }
        require(security(outside) == before, "Permission repair changed an external file's security");
        std::filesystem::remove(outside);
        std::filesystem::remove(store);
        std::filesystem::remove(nested);
        std::filesystem::remove(sidecar);
    }
    std::string contents;
    std::getline(std::ifstream(journal), contents);
    require(contents == "Existing journal", "Permission repair changed the journal");
    std::filesystem::remove(journal);
    std::filesystem::remove(directory);
}
}
