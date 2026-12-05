#include "../Shared/FileSecurity.h"
#include <msi.h>
#include <msiquery.h>
#include <string>

namespace Cipherazzi::Installer
{
std::wstring data(MSIHANDLE installation)
{
    constexpr size_t MaximumCustomActionDataChars = 32768;
    std::wstring value(MaximumCustomActionDataChars, L'\0');
    DWORD length = static_cast<DWORD>(value.size());
    if (MsiGetPropertyW(installation, L"CustomActionData", value.data(), &length) != ERROR_SUCCESS || !length)
        throw std::runtime_error("The installation action has no valid configuration");
    value.resize(length);
    return value;
}

UINT failure(MSIHANDLE installation, const std::exception& error)
{
    PMSIHANDLE record = MsiCreateRecord(1);
    MsiRecordSetStringW(record, 0, L"Cipherazzi installation failed: [1]");
    MsiRecordSetStringA(record, 1, error.what());
    MsiProcessMessage(installation, INSTALLMESSAGE_ERROR, record);
    return ERROR_INSTALL_FAILURE;
}
}

extern "C" __declspec(dllexport) UINT __stdcall PrepareJournalDirectory(MSIHANDLE installation)
{
    // Reject untrusted existing files before Windows Installer can replace the directory's owner.
    try
    {
        Cipherazzi::FileSecurity::prepareJournalDirectory(Cipherazzi::Installer::data(installation));
        return ERROR_SUCCESS;
    }
    catch (const std::exception& error)
    {
        return Cipherazzi::Installer::failure(installation, error);
    }
}

extern "C" __declspec(dllexport) UINT __stdcall VerifyServiceFiles(MSIHANDLE installation)
{
    // Refuse service locations that allow replacement without changing permissions on custom folders.
    try
    {
        const auto value = Cipherazzi::Installer::data(installation);
        std::wstring_view paths = value;
        while (!paths.empty())
        {
            const auto separator = paths.find(L'|');
            const std::filesystem::path file(paths.substr(0, separator));
            if (!file.is_absolute())
                throw std::runtime_error("Service files require an absolute installation path");
            auto directory = file.parent_path();
            for (;;)
            {
                const auto handle = Cipherazzi::FileSecurity::pinDirectory(directory);
                Cipherazzi::FileSecurity::requireServiceAccess(handle.get(), directory != file.parent_path());
                if (directory == directory.root_path())
                    break;
                directory = directory.parent_path();
            }
            Cipherazzi::FileSecurity::openServiceFile(file);
            if (separator == std::wstring_view::npos)
                break;
            paths.remove_prefix(separator + 1);
        }
        return ERROR_SUCCESS;
    }
    catch (const std::exception& error)
    {
        return Cipherazzi::Installer::failure(installation, error);
    }
}

extern "C" __declspec(dllexport) UINT __stdcall ConfigureServiceRecovery(MSIHANDLE installation)
{
    // Configure handled-error recovery during installation; workers need no service configuration rights.
    try
    {
        using Manager = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, decltype(&CloseServiceHandle)>;
        const auto name = Cipherazzi::Installer::data(installation);
        Manager manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT), CloseServiceHandle);
        Cipherazzi::FileSecurity::require(bool(manager), "Open service manager");
        Manager service(OpenServiceW(manager.get(), name.c_str(), SERVICE_CHANGE_CONFIG), CloseServiceHandle);
        Cipherazzi::FileSecurity::require(bool(service), "Open installed service");
        SERVICE_FAILURE_ACTIONS_FLAG flag{TRUE};
        Cipherazzi::FileSecurity::require(
            ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag),
            "Configure service recovery");
        return ERROR_SUCCESS;
    }
    catch (const std::exception& error)
    {
        return Cipherazzi::Installer::failure(installation, error);
    }
}
