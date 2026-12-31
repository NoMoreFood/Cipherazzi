#pragma once

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <system_error>

namespace Cipherazzi::FileSecurity
{
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;

inline void require(bool success, const char* operation)
{
    if (!success)
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), operation);
}

// Hold the directory without delete sharing while its children are opened by name.
inline Handle pinDirectory(const std::filesystem::path& directory)
{
    const auto raw = CreateFileW(directory.c_str(), FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(raw != INVALID_HANDLE_VALUE, "Open protected directory");
    Handle handle(raw, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    require(GetFileInformationByHandle(raw, &info), "Inspect protected directory");
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        throw std::runtime_error("A protected directory must be an ordinary directory");
    return handle;
}

// Replaces an ordinary file's or directory's permissions with a protected list built from an SDDL string.
inline void applyDacl(const std::filesystem::path& path, const wchar_t* sddl)
{
    const auto attributes = GetFileAttributesW(path.c_str());
    require(attributes != INVALID_FILE_ATTRIBUTES, "Inspect installation path");
    if (attributes & FILE_ATTRIBUTE_REPARSE_POINT)
        throw std::runtime_error("Installation paths must be ordinary files and directories");
    PSECURITY_DESCRIPTOR raw = nullptr;
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &raw, nullptr),
        "Build permissions");
    std::unique_ptr<void, decltype(&LocalFree)> security(raw, LocalFree);
    PACL acl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    require(GetSecurityDescriptorDacl(raw, &present, &acl, &defaulted) != FALSE, "Read permissions");
    const auto error = SetNamedSecurityInfoW(const_cast<PWSTR>(path.c_str()), SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, acl, nullptr);
    if (error)
        throw std::system_error(static_cast<int>(error), std::system_category(), "Apply permissions");
}

inline bool administrator()
{
    BYTE group[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof(group);
    BOOL member = FALSE;
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, group, &size) &&
        CheckTokenMembership(nullptr, group, &member) && member;
}

// An administrator's new objects belong to that account, whose unelevated processes can still rewrite them, so
// ownership moves to the Administrators group. The permissions must already grant that group WRITE_OWNER.
inline void assignAdministrativeOwner(const std::filesystem::path& path)
{
    BYTE group[SECURITY_MAX_SID_SIZE]{};
    DWORD size = sizeof(group);
    require(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, group, &size), "Build administrator identity");
    const auto error = SetNamedSecurityInfoW(const_cast<PWSTR>(path.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION, group, nullptr, nullptr, nullptr);
    if (error)
        throw std::system_error(static_cast<int>(error), std::system_category(), "Assign ownership");
}

inline void protect(const std::filesystem::path& path, bool directory)
{
    // Administrators and SYSTEM can write; ordinary users can read the journal and run the viewer.
    const auto attributes = GetFileAttributesW(path.c_str());
    require(attributes != INVALID_FILE_ATTRIBUTES, "Inspect installation path");
    if (bool(attributes & FILE_ATTRIBUTE_DIRECTORY) != directory)
        throw std::runtime_error("Installation paths must be ordinary files and directories");
    applyDacl(path, directory ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)" :
        L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)");
    if (administrator())
        assignAdministrativeOwner(path);
}

// An individual owner can rewrite the permissions even when the access list grants only read access.
inline void requireAdministrativeOwner(const std::filesystem::path& path)
{
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
        throw std::runtime_error("Existing paths must be ordinary files and directories");
    const auto error = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
        nullptr, nullptr, nullptr, &raw);
    std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
    if (error || !owner ||
        (!IsWellKnownSid(owner, WinBuiltinAdministratorsSid) && !IsWellKnownSid(owner, WinLocalSystemSid)))
        throw std::runtime_error("An existing path must be owned by Administrators or SYSTEM. "
            "Remove it or change its owner and try again");
}

enum class AccessScope { Private, Service, Ancestor };

inline bool trustedPrincipal(PSID sid, AccessScope scope)
{
    if (!sid)
        return false;
    if (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) || IsWellKnownSid(sid, WinLocalSystemSid))
        return true;
    if (scope == AccessScope::Private)
        return false;

    // Program Files grants Windows Modules Installer inherited control of installed components.
    static const auto installer = []
    {
        PSID value = nullptr;
        require(ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            &value), "Resolve TrustedInstaller");
        return std::unique_ptr<void, decltype(&LocalFree)>(value, LocalFree);
    }();
    return EqualSid(sid, installer.get()) != FALSE;
}

inline bool trustedWriters(PACL acl, AccessScope scope)
{
    // Parents must prevent replacement. Only the application folder and its files must also prevent additions.
    constexpr ACCESS_MASK replace = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
    constexpr ACCESS_MASK modify = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
        GENERIC_WRITE;
    const auto writes = scope == AccessScope::Ancestor ? replace : replace | modify;
    if (!acl)
        return false;
    for (DWORD index = 0; index < acl->AceCount; ++index)
    {
        void* rawAce = nullptr;
        require(GetAce(acl, index, &rawAce) != FALSE, "Read permissions");
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
        if (ace->Header.AceType == ACCESS_DENIED_ACE_TYPE ||
            (scope != AccessScope::Private && (ace->Header.AceFlags & INHERIT_ONLY_ACE)))
            continue;
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            ((ace->Mask & writes) && !trustedPrincipal(const_cast<DWORD*>(&ace->SidStart), scope)))
            return false;
    }
    return true;
}

inline void checkWriters(PACL acl, AccessScope scope)
{
    if (!acl)
        throw std::runtime_error("Could not verify permissions on an existing path");
    if (!trustedWriters(acl, scope))
        throw std::runtime_error("The path grants non-administrative write or replacement access");
}

inline void requireAdministrativeWrites(const std::filesystem::path& path)
{
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    const auto error = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, &acl, nullptr, &raw);
    std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
    if (error)
        throw std::system_error(static_cast<int>(error), std::system_category(), "Read permissions");
    checkWriters(acl, AccessScope::Private);
}

inline void requireServiceAccess(HANDLE file, bool ancestor = false)
{
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR raw = nullptr;
    const auto error = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &raw);
    std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
    const auto scope = ancestor ? AccessScope::Ancestor : AccessScope::Service;
    if (error || !trustedPrincipal(owner, scope))
        throw std::runtime_error("Service files and folders must have an administrative owner");
    checkWriters(acl, scope);
}

inline Handle openServiceFile(const std::filesystem::path& path)
{
    const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(raw != INVALID_HANDLE_VALUE, "Open service file");
    Handle file(raw, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(raw) != FILE_TYPE_DISK || !GetFileInformationByHandle(raw, &info) ||
        info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        throw std::runtime_error("Service files must be ordinary files");
    requireServiceAccess(raw);
    return file;
}

inline Handle openJournalItem(const std::filesystem::path& path, bool& restricted)
{
    // A metadata-only handle does not enforce exclusive sharing. Include FILE_LIST_DIRECTORY (FILE_READ_DATA
    // on files) to prevent SetSecurityInfo from propagating permissions to unchecked children.
    auto open = [&]
    {
        constexpr DWORD access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER;
        return CreateFileW(path.c_str(), access, 0, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    };
    auto file = open();
    restricted = file == INVALID_HANDLE_VALUE;
    if (!restricted)
        return Handle(file, CloseHandle);
    require(GetLastError() == ERROR_ACCESS_DENIED, "Open journal item");

    // Use a temporary thread token only to open items whose permissions exclude the installer.
    require(ImpersonateSelf(SecurityImpersonation), "Prepare journal permission repair");
    struct Revert
    {
        ~Revert() { RevertToSelf(); }
    } revert;
    HANDLE raw = nullptr;
    require(OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, TRUE, &raw), "Open repair token");
    Handle token(raw, CloseHandle);
    for (const auto name : {SE_BACKUP_NAME, SE_RESTORE_NAME})
    {
        TOKEN_PRIVILEGES privilege{};
        privilege.PrivilegeCount = 1;
        privilege.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        require(LookupPrivilegeValueW(nullptr, name, &privilege.Privileges[0].Luid) &&
            AdjustTokenPrivileges(raw, FALSE, &privilege, 0, nullptr, nullptr) && GetLastError() == ERROR_SUCCESS,
            "Enable journal permission repair");
    }
    file = open();
    require(file != INVALID_HANDLE_VALUE, "Open restricted journal item");
    return Handle(file, CloseHandle);
}

inline void prepareJournalDirectory(std::filesystem::path directory)
{
    if (directory.filename().empty())
        directory = directory.parent_path();
    if (!directory.is_absolute() || directory == directory.root_path())
        throw std::runtime_error("The journal directory must be an absolute folder below the volume root");
    if (!administrator())
        throw std::runtime_error("Preparing the service journal requires administrative access");

    // Repair the verified object itself. Never transfer ownership through a link to another location.
    auto repair = [&](const std::filesystem::path& path, bool root, bool privateStore)
    {
        bool restricted = false;
        const auto file = openJournalItem(path, restricted);
        BY_HANDLE_FILE_INFORMATION info{};
        require(GetFileInformationByHandle(file.get(), &info), "Inspect journal item");
        const bool folder = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (GetFileType(file.get()) != FILE_TYPE_DISK || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (!folder && (root || info.nNumberOfLinks != 1)))
            throw std::runtime_error("Journal storage cannot contain reparse points or hard links");

        // Only the default metadata journal and its sidecars need to be readable by all Viewer users.
        bool journal = false;
        if (!folder && path.parent_path() == directory)
        {
            const auto name = path.filename();
            for (const auto leaf : {L"capture.db", L"capture.db-wal", L"capture.db-shm", L"capture.db-journal"})
                journal |= _wcsicmp(name.c_str(), leaf) == 0;
        }
        const auto permissions = root ? L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)" :
            journal ? L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)" :
            folder ? L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" : L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
        PSECURITY_DESCRIPTOR raw = nullptr;
        require(ConvertStringSecurityDescriptorToSecurityDescriptorW(permissions, SDDL_REVISION_1, &raw, nullptr),
            "Build journal permissions");
        std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
        PSID owner = nullptr;
        PACL acl = nullptr;
        BOOL present = FALSE, defaulted = FALSE;
        require(GetSecurityDescriptorOwner(raw, &owner, &defaulted) &&
            GetSecurityDescriptorDacl(raw, &present, &acl, &defaulted), "Read journal permissions");

        // Retain safe custom read permissions on other journals, logs and configuration files.
        std::unique_ptr<void, decltype(&LocalFree)> original(nullptr, LocalFree);
        if (!root && !journal && !privateStore && !restricted)
        {
            PSECURITY_DESCRIPTOR previous = nullptr;
            PACL existing = nullptr;
            const auto error = GetSecurityInfo(file.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                nullptr, nullptr, &existing, nullptr, &previous);
            if (error)
                throw std::system_error(static_cast<int>(error), std::system_category(), "Read journal permissions");
            original.reset(previous);
            if (trustedWriters(existing, AccessScope::Private))
                acl = existing;
        }
        const auto error = SetSecurityInfo(file.get(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION |
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, owner, nullptr, acl, nullptr);
        if (error)
            throw std::system_error(static_cast<int>(error), std::system_category(), "Repair journal permissions");
    };

    // Secure each parent before enumerating its children, keeping the HTTP Spy subtree private.
    require(CreateDirectoryW(directory.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS,
        "Create journal directory");
    repair(directory, true, false);
    const auto pinned = pinDirectory(directory);
    size_t entries = 0;
    bool privateStore = false;
    for (std::filesystem::recursive_directory_iterator item(directory), end; item != end; ++item)
    {
        if (++entries > 4096)
            throw std::runtime_error("The existing journal directory holds too many items to secure");
        if (!item.depth())
            privateStore = _wcsicmp(item->path().filename().c_str(), L"HttpSpy") == 0;
        repair(item->path(), false, privateStore);
    }
}
}
