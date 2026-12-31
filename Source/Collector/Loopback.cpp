#include "Loopback.h"
#include "Capture.h"
#include "Crypto.h"

#include <winsock2.h>
#include <windows.h>
#include <windivert.h>
#include <filesystem>
#include <stdexcept>
#include <thread>

namespace Cipherazzi
{
static_assert(DivertCaptureLimit == WINDIVERT_MTU_MAX && sizeof(WINDIVERT_ADDRESS) == 80);

std::vector<uint8_t> readLoopbackFile(const std::filesystem::path& path, const LoopbackFile& expected,
    FileSecurity::Handle* retained)
{
    const auto raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    FileSecurity::require(raw != INVALID_HANDLE_VALUE, "Open loopback capture package file");
    FileSecurity::Handle file(raw, CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    FileSecurity::require(GetFileInformationByHandle(file.get(), &info), "Inspect loopback capture package file");

    // Keep the verified bytes so installation never reopens the source by name.
    std::vector<uint8_t> bytes(expected.size);
    DWORD read = 0;
    if (GetFileType(file.get()) != FILE_TYPE_DISK ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow != expected.size ||
        !ReadFile(file.get(), bytes.data(), expected.size, &read, nullptr) || read != expected.size ||
        sha256(bytes) != expected.digest)
        throw std::runtime_error("Loopback capture package verification failed for " + utf8(expected.name));
    if (retained)
        *retained = std::move(file);
    return bytes;
}

std::filesystem::path collectorPath()
{
    std::wstring executable(MaximumExtendedPathChars, L'\0');
    const auto length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (!length || length >= executable.size())
        throw std::runtime_error("Could not locate the collector executable");
    executable.resize(length);
    return executable;
}

bool LoopbackLibrary::available()
{
    // A network-only installation can omit WinDivert. Check the package without loading it or starting a driver.
    try { LoopbackLibrary{}.verify(collectorPath()); }
    catch (const std::exception&) { return false; }
    return true;
}

std::filesystem::path LoopbackLibrary::verify(const std::filesystem::path& executable)
{
    // Keep the verified library and driver read-locked for every capture that uses them.
    const auto directory = std::filesystem::canonical(executable.parent_path()) / L"CipherazziLoopback";
    directory_ = FileSecurity::pinDirectory(directory);
    const auto path = directory / LoopbackFiles[0].name;
    readLoopbackFile(path, LoopbackFiles[0], &library_);
    readLoopbackFile(directory / LoopbackFiles[1].name, LoopbackFiles[1], &driver_);
    return path;
}

HMODULE LoopbackLibrary::load(const std::filesystem::path& executable)
{
    const auto path = verify(executable);
    module_.reset(LoadLibraryExW(path.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32));
    if (!module_)
        throw std::runtime_error("Loopback capture package is unavailable; restore CipherazziLoopback "
            "beside the collector");
    return module_.get();
}

struct DivertCapture::Impl
{
    Sink sink;
    Counters& counters;
    LoopbackLibrary library;
    HANDLE handle{};
    decltype(&WinDivertOpen) open{};
    decltype(&WinDivertRecvEx) receive{};
    decltype(&WinDivertShutdown) shutdown{};
    decltype(&WinDivertClose) close{};
    decltype(&WinDivertSetParam) parameter{};
    std::atomic<bool> stopping{};
    std::atomic<DWORD> fatal{};
    std::thread reader;

    Impl(Sink output, Counters& stats) : sink(std::move(output)), counters(stats) {}
    ~Impl() { stop(); }

    void start(CaptureMode mode)
    {
        // Load only the packaged capture library and its system dependencies.
        const auto module = library.load(collectorPath());
        auto load = [&](auto& function, const char* name)
        {
            function = reinterpret_cast<std::remove_reference_t<decltype(function)>>(GetProcAddress(module, name));
            if (!function)
                throw std::runtime_error("The loopback capture package exposes an incompatible API");
        };
        load(open, "WinDivertOpen");
        load(receive, "WinDivertRecvEx");
        load(shutdown, "WinDivertShutdown");
        load(close, "WinDivertClose");
        load(parameter, "WinDivertSetParam");

        // Use a single read-only handle when Packet Monitor cannot supply network traffic.
        std::string filter = mode == CaptureMode::Loopback ? "loopback and " :
            mode == CaptureMode::Network ? "not loopback and " : "";
        filter += "(tcp or udp or protocol == 47 or protocol == 115 or protocol == 132)";
        const auto opened = open(filter.c_str(), WINDIVERT_LAYER_NETWORK, 0,
            WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
        if (opened == INVALID_HANDLE_VALUE)
        {
            const auto error = GetLastError();
            throw std::runtime_error("WinDivert capture could not start (" + std::to_string(error) +
                "). Use an elevated console and allow the signed driver.");
        }
        handle = opened;
        constexpr uint64_t WinDivertQueueLength = 16384;
        constexpr uint64_t WinDivertQueueTimeMs = 1000;
        if (!parameter(handle, WINDIVERT_PARAM_QUEUE_LENGTH, WinDivertQueueLength) ||
            !parameter(handle, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_SIZE_MAX) ||
            !parameter(handle, WINDIVERT_PARAM_QUEUE_TIME, WinDivertQueueTimeMs))
            throw std::runtime_error("Could not configure WinDivert capture buffering");

        // Preserve the driver's capture time when converting its monotonic timestamps to Unix microseconds.
        LARGE_INTEGER frequency{};
        if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0)
            throw std::runtime_error("Could not read the WinDivert capture clock");
        reader = std::thread([this, frequency, mode]
        {
            constexpr size_t AddressBatchSize = 64;

            // Fit a maximum-size packet without pinning a large mostly empty buffer on every receive.
            std::vector<uint8_t> packets(DivertCaptureLimit);
            std::array<WINDIVERT_ADDRESS, AddressBatchSize> addresses;
            LARGE_INTEGER clock{};
            QueryPerformanceCounter(&clock);
            auto epoch = nowUs();
            auto refreshed = clock.QuadPart;
            size_t reads = 0;
            bool queued = false;
            for (;;)
            {
                // Sample the queue periodically; avoid locking a batch-length output for mostly empty queues.
                const bool batch = queued || (++reads % AddressBatchSize == 0);
                UINT length{}, addressLength = batch ? sizeof(addresses) : sizeof(WINDIVERT_ADDRESS);
                if (!receive(handle, packets.data(), static_cast<UINT>(packets.size()), &length, 0,
                    addresses.data(), batch ? &addressLength : nullptr, nullptr))
                {
                    const auto error = GetLastError();
                    if (stopping && (error == ERROR_NO_DATA || error == ERROR_OPERATION_ABORTED ||
                        error == ERROR_INVALID_HANDLE))
                        break;
                    if (error == ERROR_INSUFFICIENT_BUFFER)
                    {
                        ++counters.truncated;
                        continue;
                    }
                    fatal = error ? error : ERROR_OPERATION_ABORTED;
                    break;
                }
                if (!addressLength || addressLength > sizeof(addresses) ||
                    addressLength % sizeof(WINDIVERT_ADDRESS) || length > packets.size())
                {
                    fatal = ERROR_INVALID_DATA;
                    break;
                }
                const size_t count = addressLength / sizeof(WINDIVERT_ADDRESS);
                queued = count > 1;

                // Receive already queued packets together, retaining each packet's own address and capture time.
                size_t offset = 0;
                for (size_t index = 0; index < count; ++index)
                {
                    const auto remaining = Bytes(packets).subspan(offset, length - offset);
                    const auto version = remaining.empty() ? 0 : remaining[0] >> 4;
                    const size_t header = version == 4 ? Ipv4MinimumBytes : version == 6 ? Ipv6HeaderBytes : 0;
                    const size_t size = count == 1 ? length : remaining.size() < header || !header ? 0 : version == 4 ?
                        be16(remaining, 2) :
                        Ipv6HeaderBytes + be16(remaining, 4);
                    if (!size || (count > 1 && size < header) || size > remaining.size() ||
                        size > DivertCaptureLimit)
                    {
                        fatal = ERROR_INVALID_DATA;
                        break;
                    }
                    offset += size;
                    const auto& address = addresses[index];
                    if (address.Layer != WINDIVERT_LAYER_NETWORK || address.Event != WINDIVERT_EVENT_NETWORK_PACKET ||
                        !address.Sniffed || (address.Loopback && (!address.Outbound || mode == CaptureMode::Network)) ||
                        (!address.Loopback && mode == CaptureMode::Loopback))
                    {
                        ++counters.unsupported;
                        continue;
                    }
                    const auto elapsed = address.Timestamp - clock.QuadPart;
                    const auto timestamp = epoch + elapsed / frequency.QuadPart * MicrosecondsPerSecond +
                        elapsed % frequency.QuadPart * MicrosecondsPerSecond / frequency.QuadPart;
                    sink(remaining.first(size), timestamp, address.Loopback != 0);
                }
                if (fatal || offset != length)
                {
                    fatal = ERROR_INVALID_DATA;
                    break;
                }
                LARGE_INTEGER current{};
                QueryPerformanceCounter(&current);
                if (current.QuadPart - refreshed >= frequency.QuadPart)
                {
                    clock = current;
                    epoch = nowUs();
                    refreshed = current.QuadPart;
                }
            }
        });
    }

    void stop()
    {
        // Stop new captures and drain packets already queued before releasing the driver handle.
        if (!handle)
            return;
        stopping = true;
        const auto ended = shutdown(handle, WINDIVERT_SHUTDOWN_RECV);
        if (!ended)
            close(handle);
        if (reader.joinable())
            reader.join();
        if (ended)
            close(handle);
        handle = nullptr;
    }
};

DivertCapture::DivertCapture(Sink sink, Counters& counters, CaptureMode mode) :
    impl_(std::make_unique<Impl>(std::move(sink), counters))
{
    impl_->start(mode);
}

DivertCapture::~DivertCapture() = default;
void DivertCapture::stop() { impl_->stop(); }
void DivertCapture::check()
{
    if (const auto error = impl_->fatal.load())
        throw std::runtime_error("WinDivert capture stopped (" + std::to_string(error) + ")");
}
}
