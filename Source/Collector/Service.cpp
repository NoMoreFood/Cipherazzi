#include "Service.h"
#include "Capture.h"
#include "Crypto.h"
#include "../Shared/FileSecurity.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <system_error>

namespace Cipherazzi
{
namespace ServiceSupport
{
constexpr wchar_t Name[] = L"Cipherazzi";
using Manager = std::unique_ptr<std::remove_pointer_t<SC_HANDLE>, decltype(&CloseServiceHandle)>;
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;

using FileSecurity::require;

static constexpr size_t ImageCompareBufferBytes = 65536;
static constexpr DWORD MaximumServiceConfigBytes = 65536;
static constexpr ULONGLONG ServiceTransitionTimeoutMs = 60000;
static constexpr DWORD ServicePollIntervalMs = 100;
static constexpr DWORD ProcessExitWaitMs = 10000;
static constexpr DWORD SetupLockWaitMs = 30000;
static constexpr DWORD ServiceWaitHintMs = 30000;
static constexpr DWORD ServicePreshutdownTimeoutMs = 30000;
static constexpr uint64_t MaximumServiceLogBytes = 1024 * 1024;
static constexpr DWORD RestartDelayFirstMs = 5000;
static constexpr DWORD RestartDelaySecondMs = 15000;
static constexpr DWORD RestartDelayThirdMs = 60000;
static constexpr DWORD FailureResetPeriodSeconds = 86400;

struct LoopbackFile
{
    const wchar_t* name;
    DWORD size;
    std::string_view digest;
};

// These hashes pin the files from the WinDivert archive verified by Build/Restore.ps1.
constexpr LoopbackFile LoopbackFiles[]{
    {L"WinDivert.dll", 47616, "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"},
    {L"WinDivert64.sys", 94144, "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"},
    {L"LICENSE", 61349, "14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628"}
};

std::filesystem::path executable(bool installed)
{
    std::wstring buffer(MaximumExtendedPathChars, L'\0');
    const auto length = installed ? GetSystemDirectoryW(buffer.data(), static_cast<UINT>(buffer.size())) :
        GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    require(length != 0 && length < buffer.size(), "Resolve executable path");
    buffer.resize(length);
    return installed ? std::filesystem::path(buffer) / L"Cipherazzi.Collector.exe" : std::filesystem::path(buffer);
}

using FileSecurity::protect;

std::vector<uint8_t> readLoopbackFile(const std::filesystem::path& path, const LoopbackFile& expected)
{
    const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(raw != INVALID_HANDLE_VALUE, "Open loopback capture package file");
    const Handle file(raw, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    require(GetFileInformationByHandle(file.get(), &info), "Inspect loopback capture package file");

    // Keep the verified bytes so installation never reopens the source by name.
    std::vector<uint8_t> bytes(expected.size);
    DWORD read = 0;
    if (GetFileType(file.get()) != FILE_TYPE_DISK ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow != expected.size ||
        !ReadFile(file.get(), bytes.data(), expected.size, &read, nullptr) || read != expected.size ||
        sha256(bytes) != expected.digest)
        throw std::runtime_error("Loopback capture package verification failed for " + utf8(expected.name));
    return bytes;
}

void installLoopbackFile(const std::filesystem::path& path, Bytes bytes, SECURITY_ATTRIBUTES& security)
{
    // Publish the complete file atomically in the protected destination directory.
    auto temporary = path;
    temporary += L"." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64()) + L".tmp";
    const auto raw = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, &security, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
        nullptr);
    require(raw != INVALID_HANDLE_VALUE, "Stage loopback package file");
    std::unique_ptr<const wchar_t, decltype(&DeleteFileW)> staged(temporary.c_str(), DeleteFileW);
    Handle file(raw, CloseHandle);
    const auto size = static_cast<DWORD>(bytes.size());
    DWORD written = 0;
    require(WriteFile(file.get(), bytes.data(), size, &written, nullptr), "Write staged loopback package file");
    if (written != size)
        throw std::runtime_error("Could not write the complete loopback package file");
    require(FlushFileBuffers(file.get()), "Flush staged loopback package file");
    file.reset();
    require(MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_WRITE_THROUGH),
        "Install verified loopback package file");
    static_cast<void>(staged.release());
}

std::wstring quote(const std::wstring& value)
{
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (const auto character : value)
    {
        if (character == L'\\')
        {
            ++slashes;
            continue;
        }
        result.append(character == L'\"' ? slashes * 2 + 1 : slashes, L'\\');
        result += character;
        slashes = 0;
    }
    result.append(slashes * 2, L'\\');
    return result + L'\"';
}

bool sameImage(const std::filesystem::path& first, const std::filesystem::path& second)
{
    if (!std::filesystem::exists(second) || std::filesystem::file_size(first) != std::filesystem::file_size(second))
        return false;
    std::ifstream left(first, std::ios::binary), right(second, std::ios::binary);
    std::array<char, ImageCompareBufferBytes> a{}, b{};
    while (left && right)
    {
        left.read(a.data(), a.size());
        right.read(b.data(), b.size());
        if (left.gcount() != right.gcount() || !std::equal(a.begin(), a.begin() + left.gcount(), b.begin()))
            return false;
    }
    return left.eof() && right.eof();
}

std::vector<uint8_t> configuration(SC_HANDLE service)
{
    DWORD size = 0;
    QueryServiceConfigW(service, nullptr, 0, &size);
    require(size != 0 && size <= MaximumServiceConfigBytes, "Read service configuration");
    std::vector<uint8_t> buffer(size);
    require(QueryServiceConfigW(service, reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data()), size, &size),
        "Read service configuration");
    const auto* config = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(buffer.data());
    int count = 0;
    auto* raw = CommandLineToArgvW(config->lpBinaryPathName, &count);
    std::unique_ptr<void, decltype(&LocalFree)> arguments(raw, LocalFree);
    if (!raw || count < 2 || _wcsicmp(raw[0], executable(true).c_str()) != 0 ||
        std::wstring_view(raw[1]) != L"--service" || config->dwServiceType != SERVICE_WIN32_OWN_PROCESS)
        throw std::runtime_error("An unrelated service already uses the Cipherazzi name");
    return buffer;
}

SERVICE_STATUS_PROCESS status(SC_HANDLE service)
{
    SERVICE_STATUS_PROCESS result{};
    DWORD size = 0;
    require(QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&result),
        sizeof(result), &size), "Read service status");
    return result;
}

void start(SC_HANDLE service)
{
    if (status(service).dwCurrentState == SERVICE_RUNNING)
        return;
    if (!StartServiceW(service, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        require(false, "Start service");
    const auto deadline = GetTickCount64() + ServiceTransitionTimeoutMs;
    for (;;)
    {
        const auto current = status(service);
        if (current.dwCurrentState == SERVICE_RUNNING)
            return;
        if (current.dwCurrentState == SERVICE_STOPPED || GetTickCount64() >= deadline)
            throw std::runtime_error("Service startup failed; inspect ProgramData\\Cipherazzi\\service.log");
        Sleep(ServicePollIntervalMs);
    }
}

void stop(SC_HANDLE service)
{
    const auto deadline = GetTickCount64() + ServiceTransitionTimeoutMs;
    Handle process(nullptr, CloseHandle);
    for (;;)
    {
        const auto current = status(service);
        if (current.dwProcessId && !process)
        {
            process.reset(OpenProcess(SYNCHRONIZE, FALSE, current.dwProcessId));
            if (!process && GetLastError() != ERROR_INVALID_PARAMETER)
                require(false, "Wait for collector process");
        }
        if (current.dwCurrentState == SERVICE_STOPPED)
            break;
        if (current.dwCurrentState == SERVICE_RUNNING || current.dwCurrentState == SERVICE_PAUSED)
        {
            SERVICE_STATUS ignored{};
            if (!ControlService(service, SERVICE_CONTROL_STOP, &ignored) && GetLastError() != ERROR_SERVICE_NOT_ACTIVE)
                require(false, "Stop service");
        }
        if (GetTickCount64() >= deadline)
            throw std::runtime_error("Service did not stop; installation was left intact");
        Sleep(ServicePollIntervalMs);
    }
    if (process && WaitForSingleObject(process.get(), ProcessExitWaitMs) != WAIT_OBJECT_0)
        throw std::runtime_error("Collector process did not exit; installation was left intact");
}

bool removeImage(const std::filesystem::path& path)
{
    const auto attributes = GetFileAttributesW(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES)
    {
        if (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            throw std::runtime_error("The installed executable is not an ordinary file; it was left intact");
        if (attributes & FILE_ATTRIBUTE_READONLY)
            require(SetFileAttributesW(path.c_str(), attributes & ~FILE_ATTRIBUTE_READONLY),
                "Remove read-only attribute");
    }
    if (DeleteFileW(path.c_str()))
        return false;
    const auto error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
        return false;
    if (error != ERROR_SHARING_VIOLATION && error != ERROR_ACCESS_DENIED)
        require(false, "Remove installed executable");

    // Rename a running image before scheduling deletion so a reinstall survives the next reboot.
    auto retired = path;
    retired += L"." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64()) + L".remove";
    require(MoveFileExW(path.c_str(), retired.c_str(), 0), "Retire installed executable");
    if (!MoveFileExW(retired.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT))
    {
        const auto failure = GetLastError();
        MoveFileExW(retired.c_str(), path.c_str(), 0);
        SetLastError(failure);
        require(false, "Schedule executable cleanup");
    }
    std::cout << "The retired executable will be deleted at the next restart.\n";
    return true;
}

void removePackageDirectory(const std::filesystem::path& directory, bool retiredFiles)
{
    if (RemoveDirectoryW(directory.c_str()))
        return;
    const auto error = GetLastError();
    if (error == ERROR_DIR_NOT_EMPTY)
    {
        // Windows removes only an empty directory after processing the queued file deletions.
        if (retiredFiles)
            require(MoveFileExW(directory.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT),
                "Schedule loopback package directory cleanup");
        return;
    }
    require(error == ERROR_PATH_NOT_FOUND || error == ERROR_FILE_NOT_FOUND, "Remove loopback package directory");
}

Handle setupMutex()
{
    Handle mutex(CreateMutexW(nullptr, FALSE, L"Global\\Cipherazzi.Setup"), CloseHandle);
    require(bool(mutex), "Open installation lock");
    const auto result = WaitForSingleObject(mutex.get(), SetupLockWaitMs);
    if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED)
        throw std::runtime_error("Another installation operation is still running");
    return mutex;
}

void log(std::string_view message) noexcept
{
    try
    {
        const auto path = serviceDatabase().parent_path() / L"service.log";
        std::error_code error;
        const auto size = std::filesystem::file_size(path, error);
        std::ofstream output(path, !error && size > MaximumServiceLogBytes ? std::ios::trunc : std::ios::app);
        SYSTEMTIME time{};
        GetSystemTime(&time);
        char timestamp[32]{};
        sprintf_s(timestamp, "%04u-%02u-%02uT%02u:%02u:%02uZ", time.wYear, time.wMonth, time.wDay,
            time.wHour, time.wMinute, time.wSecond);
        output << timestamp << "  PID " << GetCurrentProcessId() << "  " << message << '\n';
    }
    catch (...) {}
}

struct Runtime
{
    std::atomic<bool>& stopped;
    std::function<void()> work;
    std::atomic<int> result{};
    SERVICE_STATUS_HANDLE handle{};
    SERVICE_STATUS current{SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING};
    std::mutex mutex;
    static Runtime* active;

    void progress(ServicePhase phase)
    {
        std::lock_guard lock(mutex);
        if (!handle || current.dwCurrentState == SERVICE_STOPPED)
            return;
        if (phase == ServicePhase::Running && current.dwCurrentState != SERVICE_STOP_PENDING)
        {
            current.dwCurrentState = SERVICE_RUNNING;
            current.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN;
            current.dwCheckPoint = current.dwWaitHint = 0;
        }
        else
        {
            current.dwCurrentState = phase == ServicePhase::Starting ? SERVICE_START_PENDING : SERVICE_STOP_PENDING;
            current.dwControlsAccepted = 0;
            ++current.dwCheckPoint;
            current.dwWaitHint = ServiceWaitHintMs;
        }
        SetServiceStatus(handle, &current);
    }

    static DWORD WINAPI control(DWORD code, DWORD, void*, void* context) noexcept
    {
        auto& self = *static_cast<Runtime*>(context);
        if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN || code == SERVICE_CONTROL_PRESHUTDOWN)
        {
            self.stopped.store(true);
            self.progress(ServicePhase::Stopping);
            return NO_ERROR;
        }
        if (code == SERVICE_CONTROL_INTERROGATE)
        {
            std::lock_guard lock(self.mutex);
            if (self.handle && self.current.dwCurrentState != SERVICE_STOPPED)
                SetServiceStatus(self.handle, &self.current);
            return NO_ERROR;
        }
        return ERROR_CALL_NOT_IMPLEMENTED;
    }

    static void WINAPI main(DWORD, wchar_t**)
    {
        auto& self = *active;
        self.handle = RegisterServiceCtrlHandlerExW(Name, control, &self);
        if (!self.handle)
        {
            self.result.store(1);
            log("Service control registration failed");
            return;
        }
        self.progress(ServicePhase::Starting);
        log("Starting capture service");
        try
        {
            self.work();
            log("Capture stopped; queues drained");
        }
        catch (const std::exception& error)
        {
            self.result.store(1);
            log(error.what());
        }
        catch (...)
        {
            self.result.store(1);
            log("Capture service failed");
        }

        // Publish STOPPED once, after the collector and every worker have released their resources.
        SERVICE_STATUS finalStatus{};
        SERVICE_STATUS_HANDLE handle;
        {
            std::lock_guard lock(self.mutex);
            self.current.dwCurrentState = SERVICE_STOPPED;
            self.current.dwControlsAccepted = self.current.dwCheckPoint = self.current.dwWaitHint = 0;
            self.current.dwWin32ExitCode = self.result.load() ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR;
            self.current.dwServiceSpecificExitCode = static_cast<DWORD>(self.result.load());
            finalStatus = self.current;
            handle = self.handle;
        }
        SetServiceStatus(handle, &finalStatus);
    }
};
Runtime* Runtime::active = nullptr;
}

std::filesystem::path serviceDatabase()
{
    PWSTR raw = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &raw)))
        throw std::runtime_error("Could not resolve ProgramData");
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> path(raw, CoTaskMemFree);
    return std::filesystem::path(raw) / L"Cipherazzi" / L"capture.db";
}

void installService(const std::vector<std::wstring>& arguments)
{
    using namespace ServiceSupport;
    if (!FileSecurity::administrator())
        throw std::runtime_error("Service installation requires an elevated console");
    auto mutex = setupMutex();
    std::unique_ptr<void, decltype(&ReleaseMutex)> release(mutex.get(), ReleaseMutex);
    Manager manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE),
        CloseServiceHandle);
    require(bool(manager), "Open Service Control Manager");
    const auto source = executable(false), destination = executable(true);
    const auto packageSource = source.parent_path() / L"CipherazziLoopback";
    const auto packageDestination = destination.parent_path() / L"CipherazziLoopback";
    const bool loopback = std::ranges::find(arguments, L"--config") != arguments.end() ||
        (std::ranges::find(arguments, L"--endpoint-only") == arguments.end() &&
            std::ranges::find(arguments, L"--no-loopback") == arguments.end());
    std::array<std::vector<uint8_t>, std::size(LoopbackFiles)> package;

    // Validate the capture package before changing the installed service or its files.
    if (loopback)
    {
        const auto sourceAttributes = GetFileAttributesW(packageSource.c_str());
        if (sourceAttributes == INVALID_FILE_ATTRIBUTES || !(sourceAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            sourceAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            throw std::runtime_error("The loopback capture package must be an ordinary directory");
        for (size_t index = 0; index < package.size(); ++index)
            package[index] = readLoopbackFile(packageSource / LoopbackFiles[index].name, LoopbackFiles[index]);
    }

    // Check whether this is a fresh install or a retry of the same configuration.
    std::wstring command = quote(destination.wstring()) + L" --service";
    for (const auto& argument : arguments)
        command += L" " + quote(argument);
    Manager service(OpenServiceW(manager.get(), Name, SERVICE_ALL_ACCESS), CloseServiceHandle);
    const bool existingService = bool(service);
    bool existingImage = false;
    if (existingService)
    {
        const auto buffer = configuration(service.get());
        const auto* config = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(buffer.data());
        if (command != config->lpBinaryPathName || config->dwStartType != SERVICE_AUTO_START ||
            _wcsicmp(config->lpServiceStartName, L"LocalSystem") != 0 || !sameImage(source, destination))
            throw std::runtime_error("Cipherazzi is already installed; "
                "uninstall before replacing its binary or options");
    }
    else
    {
        require(GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "Inspect existing service");
        existingImage = std::filesystem::exists(destination);
        if (existingImage && !sameImage(source, destination))
            throw std::runtime_error("System32 already contains a different Cipherazzi.Collector.exe; "
                "it was left intact");
    }

    std::filesystem::path staged;
    bool copied = false;
    bool packageCreated = false;
    std::vector<std::filesystem::path> packageCopied;
    packageCopied.reserve(package.size());
    try
    {
        // Reuse only protected, verified files and roll back newly published files on failure.
        if (loopback)
        {
            PSECURITY_DESCRIPTOR raw = nullptr;
            require(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)", SDDL_REVISION_1, &raw, nullptr),
                "Build loopback package permissions");
            std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, LocalFree);
            SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), raw, FALSE};
            packageCreated = CreateDirectoryW(packageDestination.c_str(), &security) != FALSE;
            if (!packageCreated)
            {
                require(GetLastError() == ERROR_ALREADY_EXISTS, "Create loopback package directory");
                const auto attributes = GetFileAttributesW(packageDestination.c_str());
                if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY))
                    throw std::runtime_error("The installed loopback package path must be a directory");
                FileSecurity::requireAdministrativeOwner(packageDestination);
                FileSecurity::requireAdministrativeWrites(packageDestination);
            }
            for (size_t index = 0; index < package.size(); ++index)
            {
                const auto& expected = LoopbackFiles[index];
                auto output = packageDestination / expected.name;
                if (GetFileAttributesW(output.c_str()) != INVALID_FILE_ATTRIBUTES)
                {
                    FileSecurity::requireAdministrativeOwner(output);
                    FileSecurity::requireAdministrativeWrites(output);
                    readLoopbackFile(output, expected);
                }
                else
                {
                    require(GetLastError() == ERROR_FILE_NOT_FOUND, "Inspect installed loopback package file");
                    installLoopbackFile(output, package[index], security);
                    packageCopied.push_back(std::move(output));
                }
            }
        }
        if (existingService)
        {
            start(service.get());
            std::cout << "Cipherazzi is already installed and running.\n";
            return;
        }
        FileSecurity::prepareJournalDirectory(serviceDatabase().parent_path());
        if (!existingImage)
        {
            wchar_t temporary[MAX_PATH]{};
            require(GetTempFileNameW(destination.parent_path().c_str(), L"CZA", 0, temporary) != 0,
                "Stage collector in System32");
            staged = temporary;
            require(CopyFileW(source.c_str(), staged.c_str(), FALSE), "Copy collector into System32");
            protect(staged, false);
            require(MoveFileExW(staged.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH),
                "Install collector image");
            copied = true;
            staged.clear();
        }
        else
            protect(destination, false);
        service.reset(CreateServiceW(manager.get(), Name, L"Cipherazzi Network Cryptography Monitor",
            SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
            command.c_str(), nullptr, nullptr, L"Tcpip\0", nullptr, nullptr));
        require(bool(service), "Register capture service");
        SERVICE_DESCRIPTIONW description{
            const_cast<PWSTR>(L"Records network cryptography metadata and local process ownership.")};
        require(ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_DESCRIPTION, &description),
            "Describe capture service");
        SERVICE_PRESHUTDOWN_INFO shutdown{ServicePreshutdownTimeoutMs};
        require(ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_PRESHUTDOWN_INFO, &shutdown), "Configure shutdown");
        start(service.get());

        // Retry failed runs without restarting an intentionally stopped collector.
        SC_ACTION actions[]{{SC_ACTION_RESTART, RestartDelayFirstMs}, {SC_ACTION_RESTART, RestartDelaySecondMs},
            {SC_ACTION_RESTART, RestartDelayThirdMs}, {SC_ACTION_NONE, 0}};
        SERVICE_FAILURE_ACTIONSW failure{FailureResetPeriodSeconds, nullptr, nullptr,
            static_cast<DWORD>(std::size(actions)), actions};
        SERVICE_FAILURE_ACTIONS_FLAG failures{TRUE};
        require(ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_FAILURE_ACTIONS, &failure) &&
            ChangeServiceConfig2W(service.get(), SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &failures), "Configure recovery");
    }
    catch (...)
    {
        if (service && !existingService)
        {
            stop(service.get());
            require(DeleteService(service.get()), "Roll back service registration");
            service.reset();
        }
        if (!staged.empty())
            DeleteFileW(staged.c_str());
        if (copied)
            removeImage(destination);
        bool retiredFiles = false;
        for (const auto& path : packageCopied)
            retiredFiles = removeImage(path) || retiredFiles;
        if (packageCreated)
            removePackageDirectory(packageDestination, retiredFiles);
        throw;
    }
    std::cout << "Installed and started Cipherazzi: " << utf8(destination.wstring())
        << "\nAutomatic startup; LocalSystem account. Use Services or sc.exe to start and stop it.\n";
}

void uninstallService()
{
    using namespace ServiceSupport;
    if (!FileSecurity::administrator())
        throw std::runtime_error("Service removal requires an elevated console");
    auto mutex = setupMutex();
    std::unique_ptr<void, decltype(&ReleaseMutex)> release(mutex.get(), ReleaseMutex);
    Manager manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT), CloseServiceHandle);
    require(bool(manager), "Open Service Control Manager");
    Manager service(OpenServiceW(manager.get(), Name,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE),
        CloseServiceHandle);
    const auto destination = executable(true);
    if (service)
    {
        configuration(service.get());
        stop(service.get());
        require(DeleteService(service.get()), "Remove service registration");
        service.reset();
    }
    else
    {
        require(GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST, "Open capture service");
        if (std::filesystem::exists(destination) && !sameImage(executable(false), destination))
            throw std::runtime_error("The service is absent and the different System32 executable was left intact");
    }
    removeImage(destination);
    const auto package = destination.parent_path() / L"CipherazziLoopback";
    const auto attributes = GetFileAttributesW(package.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES &&
        (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT)))
        throw std::runtime_error("The installed loopback package is not an ordinary directory; it was left intact");
    bool retiredFiles = false;
    for (const auto& file : LoopbackFiles)
        retiredFiles = removeImage(package / file.name) || retiredFiles;
    removePackageDirectory(package, retiredFiles);
    std::cout << "Cipherazzi service and installed executable removed. Capture databases and logs were preserved.\n";
}

int runService(std::atomic<bool>& stopped, std::function<void()> work)
{
    ServiceSupport::Runtime runtime{stopped, std::move(work)};
    ServiceSupport::Runtime::active = &runtime;
    SERVICE_TABLE_ENTRYW table[]{
        {const_cast<PWSTR>(ServiceSupport::Name), ServiceSupport::Runtime::main}, {nullptr, nullptr}};
    const auto started = StartServiceCtrlDispatcherW(table);
    ServiceSupport::Runtime::active = nullptr;
    ServiceSupport::require(started != FALSE, "Service mode must be launched by the Service Control Manager");
    return runtime.result.load();
}

void serviceProgress(ServicePhase phase)
{
    if (ServiceSupport::Runtime::active)
        ServiceSupport::Runtime::active->progress(phase);
}
}
