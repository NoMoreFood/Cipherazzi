#include "Capture.h"
#include "PacketQueue.h"
#include "Loopback.h"

#include <winsock2.h>
#include <windows.h>
#include <algorithm>
#include <bit>
#include <cstring>
#include <fstream>
#include <iostream>
#include <optional>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unordered_set>

namespace Cipherazzi
{
// These ABI declarations match the Packet Monitor API; the Windows SDK supplies no import library.
namespace PacketMonitor
{
union Address
{
    uint64_t alignment[2];
    uint8_t bytes[16];
};

struct Source
{
    int kind;
    wchar_t name[64];
    wchar_t description[128];
    uint32_t id;
    uint32_t secondaryId;
    uint32_t parentId;
    uint32_t present;
    Address detail;
};

struct SourceList
{
    uint32_t count;
    const Source* sources[1];
};

struct Constraint
{
    wchar_t name[64];
    uint32_t present;
    uint8_t mac1[6];
    uint8_t mac2[6];
    uint16_t vlan;
    uint16_t etherType;
    uint16_t dscp;
    uint8_t protocol;
    Address ip1;
    Address ip2;
    uint8_t prefix1;
    uint8_t prefix2;
    uint16_t port1;
    uint16_t port2;
    uint8_t tcpFlags;
    uint32_t encapsulation;
    uint16_t vxlanPort;
    uint64_t packets;
    uint64_t bytes;
};

struct Data
{
    const void* data;
    uint32_t size;
    uint32_t metadataOffset;
    uint32_t packetOffset;
    uint32_t packetLength;
    uint32_t missedWrite;
    uint32_t missedRead;
};

// Stream metadata is a packed wire format, independent of the configuration structure's alignment.
#pragma pack(push, 1)
struct Metadata
{
    uint64_t group;
    uint16_t count;
    uint16_t appearance;
    uint16_t direction;
    uint16_t packetType;
    uint16_t component;
    uint16_t edge;
    uint16_t reserved;
    uint32_t dropReason;
    uint32_t dropLocation;
    uint16_t processor;
    LARGE_INTEGER timestamp;
};
#pragma pack(pop)

union Event
{
    struct { uint32_t size; uint16_t truncation; } start;
    struct { BOOLEAN fatal; DWORD reason; } stop;
    struct { BOOLEAN warning; DWORD reason; uint64_t length; } process;
};

struct Configuration
{
    void* context;
    void (CALLBACK* eventCallback)(void*, const Event*, int);
    void (CALLBACK* dataCallback)(void*, const Data*);
    uint16_t multiplier;
    uint16_t truncation;
};

static_assert(sizeof(Source) == 424 && sizeof(Constraint) == 216 && sizeof(Metadata) == 40);
static_assert(offsetof(Metadata, timestamp) == 32 && sizeof(Configuration) == 32 && sizeof(Data) == 32);

void require(HRESULT result, const char* operation)
{
    if (FAILED(result))
    {
        char code[16]{};
        sprintf_s(code, "0x%08lX", static_cast<unsigned long>(result));
        throw std::runtime_error(std::string(operation) + " failed (" + code + ")");
    }
}

class Api
{
public:
    HMODULE module{};
    HANDLE handle{};
    HRESULT (WINAPI* initialize)(uint32_t, void*, HANDLE*){};
    void (WINAPI* uninitialize)(HANDLE){};
    HRESULT (WINAPI* createSession)(HANDLE, PCWSTR, HANDLE*){};
    void (WINAPI* closeSession)(HANDLE){};
    HRESULT (WINAPI* setActive)(HANDLE, BOOLEAN){};
    HRESULT (WINAPI* createStream)(HANDLE, const Configuration*, HANDLE*){};
    void (WINAPI* closeStream)(HANDLE){};
    HRESULT (WINAPI* attach)(HANDLE, void*){};
    HRESULT (WINAPI* enumerate)(HANDLE, int, BOOLEAN, SIZE_T, SIZE_T*, SourceList*){};
    HRESULT (WINAPI* addSource)(HANDLE, const Source*){};
    HRESULT (WINAPI* addConstraint)(HANDLE, const Constraint*){};

    Api() = default;
    Api(const Api&) = delete;
    Api& operator=(const Api&) = delete;
    ~Api()
    {
        if (handle)
            uninitialize(handle);
        if (module)
            FreeLibrary(module);
    }

    // The API library and the running driver can support different sets of operations.
    bool load()
    {
        module = LoadLibraryExW(L"PktMonApi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module)
            return false;
        bool complete = true;
        auto bind = [&](auto& target, const char* name)
        {
            target = reinterpret_cast<std::remove_reference_t<decltype(target)>>(GetProcAddress(module, name));
            complete = complete && target;
        };
        bind(initialize, "PacketMonitorInitialize");
        bind(uninitialize, "PacketMonitorUninitialize");
        bind(createSession, "PacketMonitorCreateLiveSession");
        bind(closeSession, "PacketMonitorCloseSessionHandle");
        bind(setActive, "PacketMonitorSetSessionActive");
        bind(createStream, "PacketMonitorCreateRealtimeStream");
        bind(closeStream, "PacketMonitorCloseRealtimeStream");
        bind(attach, "PacketMonitorAttachOutputToSession");
        bind(enumerate, "PacketMonitorEnumDataSources");
        bind(addSource, "PacketMonitorAddSingleDataSourceToSession");
        bind(addConstraint, "PacketMonitorAddCaptureConstraint");
        return complete;
    }

    static bool unsupported(HRESULT result)
    {
        return result == HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION) || result == E_NOTIMPL ||
            result == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) || result == HRESULT_FROM_WIN32(ERROR_REVISION_MISMATCH);
    }

    bool open()
    {
        if (!load())
            return false;
        const auto result = initialize(0x00010000, nullptr, &handle);
        if (unsupported(result))
            return false;
        require(result, "Packet Monitor initialization");
        return true;
    }

    std::vector<Source> sources(int kind) const
    {
        SIZE_T needed = 0;
        auto result = enumerate(handle, kind, FALSE, 0, &needed, nullptr);
        if (!needed)
            require(result, "Packet Monitor source enumeration");
        std::vector<uint8_t> buffer;
        for (int retry = 0; retry < 4; ++retry)
        {
            if (needed < sizeof(SourceList) || needed > 16 * 1024 * 1024)
                throw std::runtime_error("Invalid Packet Monitor source list size");
            buffer.resize(needed);
            result = enumerate(handle, kind, FALSE, buffer.size(), &needed,
                reinterpret_cast<SourceList*>(buffer.data()));
            if (SUCCEEDED(result))
                break;
            if (needed <= buffer.size())
                require(result, "Packet Monitor source enumeration");
        }
        require(result, "Packet Monitor source enumeration");
        const auto* list = reinterpret_cast<const SourceList*>(buffer.data());
        if (list->count > (buffer.size() - offsetof(SourceList, sources)) / sizeof(Source*))
            throw std::runtime_error("Invalid Packet Monitor source list");
        std::vector<Source> output;
        for (size_t i = 0; i < list->count; ++i)
        {
            const auto pointer = reinterpret_cast<uintptr_t>(list->sources[i]);
            const auto begin = reinterpret_cast<uintptr_t>(buffer.data());
            if (pointer < begin || pointer - begin > buffer.size() - sizeof(Source))
                throw std::runtime_error("Invalid Packet Monitor source entry");
            output.push_back(*list->sources[i]);
        }
        return output;
    }
};

struct Subscription
{
    Api& api;
    Counters& counters;
    PacketQueue& queue;
    std::atomic<DWORD>& fatal;
    HANDLE session{};
    HANDLE stream{};
    std::unordered_set<uint32_t> attached;
    std::atomic<bool> active{};
    std::atomic<uint32_t> missedRead{};
    std::atomic<bool> readerConfigured{};
    HANDLE readerThread{};
    int previousReaderPriority{};

    Subscription(Api& provider, Counters& stats, PacketQueue& packets, std::atomic<DWORD>& failure) :
        api(provider), counters(stats), queue(packets), fatal(failure) {}

    ~Subscription()
    {
        active.store(false);
        if (session)
            api.setActive(session, FALSE);
        if (stream)
            api.closeStream(stream);
        if (readerThread)
        {
            SetThreadPriority(readerThread, previousReaderPriority);
            CloseHandle(readerThread);
        }
        if (session)
            api.closeSession(session);
    }

    void activate()
    {
        active.store(true);
        require(api.setActive(session, TRUE), "Packet Monitor activation");
    }

    static void CALLBACK dataCallback(void* context, const Data* data) noexcept
    {
        auto& self = *static_cast<Subscription*>(context);

        // Keep the API reader responsive while protocol parsing and storage run at normal priority.
        if (!self.readerConfigured.load(std::memory_order_relaxed) &&
            !self.readerConfigured.exchange(true, std::memory_order_relaxed))
        {
            const auto current = GetCurrentThread();
            self.previousReaderPriority = GetThreadPriority(current);
            if (self.previousReaderPriority == THREAD_PRIORITY_ERROR_RETURN ||
                !DuplicateHandle(GetCurrentProcess(), current, GetCurrentProcess(), &self.readerThread,
                    THREAD_SET_INFORMATION, FALSE, 0) || !SetThreadPriority(current, THREAD_PRIORITY_HIGHEST))
                self.fatal.store(GetLastError());
        }

        // Driver write losses belong to this packet; API read losses are cumulative within the stream.
        if (data->missedWrite || data->missedRead != self.missedRead.load(std::memory_order_relaxed))
        {
            const auto previousRead = self.missedRead.exchange(data->missedRead, std::memory_order_relaxed);
            self.counters.captureLost.fetch_add(static_cast<uint32_t>(data->missedRead - previousRead) +
                static_cast<uint64_t>(data->missedWrite), std::memory_order_relaxed);
        }
        if (!data->data || data->metadataOffset > data->size ||
            data->size - data->metadataOffset < sizeof(Metadata) || data->packetOffset > data->size ||
            data->packetLength > data->size - data->packetOffset || data->packetLength > PacketMonitorCaptureLimit)
        {
            ++self.counters.malformed;
            return;
        }
        Metadata metadata;
        std::memcpy(&metadata, static_cast<const uint8_t*>(data->data) + data->metadataOffset, sizeof(metadata));
        const auto kind = static_cast<PacketKind>(metadata.packetType);
        if (kind != PacketKind::Ethernet && kind != PacketKind::Ip)
        {
            ++self.counters.unsupported;
            return;
        }

        const Bytes bytes(static_cast<const uint8_t*>(data->data) + data->packetOffset, data->packetLength);
        if (metadata.dropReason && kind == PacketKind::Ethernet)
        {
            // NDIS reports an unhandled MACsec frame again at drop, with a new packet group ID.
            auto frame = bytes;
            if (stripEthernet(frame) == EtherTypeMacsec)
                return;
        }

        const auto timestamp = filetimeUs(metadata.timestamp.QuadPart);
        // Packet Monitor reports the latest clock tick; receipt bounds its time without changing display timestamps.
        if (!self.queue.push(bytes, kind, timestamp, PacketOrigin::PacketMonitor, nowUs()))
            ++self.counters.queueLost;
    }

    static void CALLBACK eventCallback(void* context, const Event* event, int kind) noexcept
    {
        auto& self = *static_cast<Subscription*>(context);
        if (kind == 2 || (kind == 1 && self.active.load(std::memory_order_relaxed)))
            self.fatal.store(event->stop.reason ? event->stop.reason : ERROR_OPERATION_ABORTED);
        else if (kind == 3)
        {
            // Streaming callbacks only update counters; blocking diagnostics stall the capture reader.
            // Missed-read counters report discarded packets; classify warnings without counting a second loss.
            if (event->process.reason == ERROR_INSUFFICIENT_BUFFER)
                ++self.counters.truncated;
            else
                ++self.counters.malformed;
        }
    }

    void configure(const std::vector<Source>& sources)
    {
        // Select network sources and create a private capture session.
        const auto name = L"Cipherazzi-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64());
        require(api.createSession(api.handle, name.c_str(), &session), "Packet Monitor session");
        for (const auto& source : sources)
        {
            if (attached.insert(source.id).second)
                require(api.addSource(session, &source), "Packet Monitor source selection");
        }

        // Limit the stream to protocols inspected by the collector.
        Constraint constraint{};
        wcscpy_s(constraint.name, L"TCP handshakes");
        constraint.present = 1U << 5;
        constraint.protocol = IpProtocolTcp;
        require(api.addConstraint(session, &constraint), "Packet Monitor TCP filter");
        wcscpy_s(constraint.name, L"QUIC handshakes");
        constraint.protocol = IpProtocolUdp;
        require(api.addConstraint(session, &constraint), "Packet Monitor UDP filter");
        wcscpy_s(constraint.name, L"IPsec ESP");
        constraint.protocol = IpProtocolEsp;
        require(api.addConstraint(session, &constraint), "Packet Monitor ESP filter");
        wcscpy_s(constraint.name, L"IPsec AH");
        constraint.protocol = IpProtocolAh;
        require(api.addConstraint(session, &constraint), "Packet Monitor AH filter");
        wcscpy_s(constraint.name, L"SCTP");
        constraint.protocol = IpProtocolSctp;
        require(api.addConstraint(session, &constraint), "Packet Monitor SCTP filter");
        wcscpy_s(constraint.name, L"PPTP GRE");
        constraint.protocol = IpProtocolGre;
        require(api.addConstraint(session, &constraint), "Packet Monitor GRE filter");
        wcscpy_s(constraint.name, L"L2TPv3");
        constraint.protocol = IpProtocolL2tp;
        require(api.addConstraint(session, &constraint), "Packet Monitor L2TP filter");
        wcscpy_s(constraint.name, L"MACsec");
        constraint.present = 1U << 3;
        constraint.etherType = EtherTypeMacsec;
        require(api.addConstraint(session, &constraint), "Packet Monitor MACsec filter");
        const Configuration configuration{
            this, eventCallback, dataCallback, 10, PacketMonitorCaptureLimit};
        require(api.createStream(api.handle, &configuration, &stream), "Packet Monitor stream");
        require(api.attach(session, stream), "Packet Monitor output attachment");
    }
};
}

struct Capture::Impl
{
    PacketMonitor::Api api;
    HMODULE timerModule{};
    UINT (WINAPI* endPeriod)(UINT){};
    PROCESS_POWER_THROTTLING_STATE previousPower{PROCESS_POWER_THROTTLING_CURRENT_VERSION};
    bool powerChanged{};
    bool preciseTimer{};
    Engine& engine;
    Counters& counters;
    std::vector<uint32_t> requested;
    CaptureMode mode;
    bool monitor;
    std::unique_ptr<DivertCapture> driver;
    PacketQueue queue;
    std::atomic<DWORD> fatal{};
    std::vector<std::unique_ptr<PacketMonitor::Subscription>> subscriptions;
    std::thread worker;
    std::mutex errorMutex;
    std::exception_ptr error;
    HttpSpy* requestedSpy{};
    std::atomic<bool> changeSpy{};

    Impl(Engine& target, Counters& stats, const std::vector<uint32_t>& sources, CaptureMode traffic) :
        engine(target), counters(stats), requested(sources), mode(traffic),
        monitor(mode != CaptureMode::Loopback && packetMonitorAvailable()),
        queue(PacketQueue::DefaultPackets, PacketQueue::DefaultBytes,
            monitor && mode == CaptureMode::Network ? PacketMonitorCaptureLimit : DivertCaptureLimit) {}
    ~Impl()
    {
        stop();
        if (timerModule)
            FreeLibrary(timerModule);
    }

    void refresh()
    {
        if (!monitor || (!subscriptions.empty() && !requested.empty()))
            return;
        auto sources = api.sources(requested.empty() ? 1 : 0);
        const bool running = worker.joinable();
        if (!requested.empty())
        {
            std::erase_if(sources, [&](const auto& source)
            {
                return std::ranges::find(requested, source.id) == requested.end();
            });
            for (const auto id : requested)
                if (std::ranges::none_of(sources, [&](const auto& source) { return source.id == id; }))
                    throw std::runtime_error("Requested Packet Monitor source is unavailable: " + std::to_string(id));
        }

        // Retire streams only when all of their adapters have disappeared. Keep unchanged interfaces capturing.
        if (running)
        {
            std::erase_if(subscriptions, [&](const auto& subscription)
            {
                return std::ranges::none_of(sources, [&](const auto& source)
                {
                    return subscription->attached.contains(source.id);
                });
            });
            std::erase_if(sources, [&](const auto& source)
            {
                return std::ranges::any_of(subscriptions, [&](const auto& subscription)
                {
                    return subscription->attached.contains(source.id);
                });
            });
            if (sources.empty())
                return;
        }
        else if (sources.empty())
            throw std::runtime_error("No matching Packet Monitor capture sources; use --list-sources");

        // Packet Monitor can reject changes to a session after a VPN adapter has been replaced.
        auto subscription = std::make_unique<PacketMonitor::Subscription>(api, counters, queue, fatal);
        subscription->configure(sources);
        if (running)
            subscription->activate();
        subscriptions.push_back(std::move(subscription));
    }

    void start()
    {
        if (!monitor && !requested.empty())
            throw std::runtime_error("Selecting a network component requires Packet Monitor streaming. "
                "Remove --source to capture all network interfaces.");
        if (monitor)
        {
            if (!api.open())
                throw std::runtime_error("Packet Monitor streaming is no longer available");

            // The stream reader polls with Sleep(1); coarse or suppressed timers let its bounded buffer overflow.
            timerModule = LoadLibraryExW(L"winmm.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!timerModule)
                throw std::runtime_error("Could not configure packet capture timing");
            const auto beginPeriod = reinterpret_cast<UINT (WINAPI*)(UINT)>(
                GetProcAddress(timerModule, "timeBeginPeriod"));
            endPeriod = reinterpret_cast<UINT (WINAPI*)(UINT)>(GetProcAddress(timerModule, "timeEndPeriod"));
            if (!beginPeriod || !endPeriod)
                throw std::runtime_error("Could not configure packet capture timing");

            // Windows 11 can disregard a process's timer request, and only there can a process opt out. Earlier
            // versions always honor the request and reject this setting, so its absence is not an error.
            if (GetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &previousPower,
                sizeof(previousPower)))
            {
                auto power = previousPower;
                power.ControlMask |= PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
                power.StateMask &= ~PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
                powerChanged = SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &power,
                    sizeof(power)) != FALSE;
            }
            if (beginPeriod(1))
                throw std::runtime_error("Could not configure packet capture timing");
            preciseTimer = true;

            refresh();
        }
        if (!monitor || mode == CaptureMode::Combined)
            driver = std::make_unique<DivertCapture>([this](Bytes bytes, int64_t timestamp, bool local)
            {
                if (!queue.push(bytes, PacketKind::Ip, timestamp, local ? PacketOrigin::Loopback : PacketOrigin::Wire))
                    ++counters.queueLost;
            }, counters, monitor ? CaptureMode::Loopback : mode);
        worker = std::thread([this]
        {
            try
            {
                for (;;)
                {
                    const auto packet = queue.take(std::chrono::seconds(1));
                    if (changeSpy.load(std::memory_order_acquire))
                    {
                        engine.httpSpy(requestedSpy);
                        changeSpy.store(false);
                        changeSpy.notify_one();
                    }
                    if (!packet)
                    {
                        if (queue.drained())
                            break;
                        engine.expire(nowUs());
                        continue;
                    }
                    engine.packet(packet->bytes, packet->kind, packet->timestamp, packet->origin,
                        packet->ownershipUntilUs);
                    queue.release();
                }
                engine.expire(nowUs(), true);
            }
            catch (...)
            {
                std::lock_guard lock(errorMutex);
                error = std::current_exception();
                changeSpy.store(false);
                changeSpy.notify_one();
            }
        });
        if (monitor)
            subscriptions.front()->activate();
    }

    void stop()
    {
        subscriptions.clear();
        if (driver)
            driver->stop();
        if (preciseTimer)
        {
            endPeriod(1);
            preciseTimer = false;
        }
        if (powerChanged)
        {
            SetProcessInformation(GetCurrentProcess(), ProcessPowerThrottling, &previousPower, sizeof(previousPower));
            powerChanged = false;
        }
        if (worker.joinable())
        {
            queue.finish();
            worker.join();
        }
    }
};

Capture::Capture(Engine& engine, Counters& counters, const std::vector<uint32_t>& sources, CaptureMode mode) :
    impl_(std::make_unique<Impl>(engine, counters, sources, mode))
{
    impl_->start();
}

Capture::~Capture() = default;
void Capture::stop() { impl_->stop(); }
void Capture::refreshSources() { impl_->refresh(); }

void Capture::httpSpy(HttpSpy* spy)
{
    // Only the capture worker touches flow state. A failed worker must also release the waiting controller.
    {
        std::lock_guard lock(impl_->errorMutex);
        if (impl_->error)
            std::rethrow_exception(impl_->error);
        impl_->requestedSpy = spy;
        impl_->changeSpy.store(true, std::memory_order_release);
    }
    impl_->changeSpy.wait(true);
    check();
}

void Capture::check()
{
    if (const auto fatal = impl_->fatal.load())
        throw std::runtime_error("Packet Monitor streaming stopped (" + std::to_string(fatal) + ")");
    if (impl_->driver)
        impl_->driver->check();
    std::lock_guard lock(impl_->errorMutex);
    if (impl_->error)
        std::rethrow_exception(impl_->error);
}

bool Capture::packetMonitorAvailable()
{
    // Some drivers accept initialization but reject source discovery or private sessions. Only unsupported
    // operations select the alternate provider. Access errors and other failures must remain visible.
    static const bool available = []
    {
        PacketMonitor::Api api;
        if (!api.open())
            return false;
        SIZE_T needed{};
        const auto sources = api.enumerate(api.handle, 0, FALSE, 0, &needed, nullptr);
        if (api.unsupported(sources))
            return false;
        if (!needed)
            PacketMonitor::require(sources, "Packet Monitor source enumeration");

        HANDLE session{};
        const auto name = L"Cipherazzi-Probe-" + std::to_wstring(GetCurrentProcessId());
        const auto result = api.createSession(api.handle, name.c_str(), &session);
        if (api.unsupported(result))
            return false;
        PacketMonitor::require(result, "Packet Monitor session");
        api.closeSession(session);
        return true;
    }();
    return available;
}

void Capture::listSources()
{
    std::cout << "loopback\tSame-Host IP Traffic (Default)\tUse --loopback-only or --no-loopback\n";
    if (!packetMonitorAvailable())
    {
        std::cout << "network\tNetwork IP Traffic (Default)\tWinDivert, all interfaces. "
            "Packet Monitor components are unavailable.\n";
        return;
    }
    PacketMonitor::Api api;
    if (!api.open())
        throw std::runtime_error("Packet Monitor streaming is no longer available");
    for (const auto& source : api.sources(0))
        std::cout << source.id << "\t"
            << utf8(std::wstring_view(source.name, wcsnlen_s(source.name, std::size(source.name)))) << "\t"
            << utf8(std::wstring_view(source.description,
                wcsnlen_s(source.description, std::size(source.description)))) << '\n';
}

static constexpr uint32_t PcapngSectionHeaderType = 0x0a0d0d0a;
static constexpr uint32_t PcapngByteOrderBig = 0x1a2b3c4d;
static constexpr uint32_t PcapngByteOrderLittle = 0x4d3c2b1a;
static constexpr uint32_t PcapMagicBigUs = 0xa1b2c3d4;
static constexpr uint32_t PcapMagicLittleUs = 0xd4c3b2a1;
static constexpr uint32_t PcapMagicBigNs = 0xa1b23c4d;
static constexpr uint32_t PcapMagicLittleNs = 0x4d3cb2a1;
static constexpr uint16_t LinkTypeEthernet = 1;
static constexpr uint16_t LinkTypeRaw = 101;
static constexpr uint16_t LinkTypeIpv4 = 228;
static constexpr uint16_t LinkTypeIpv6 = 229;
static constexpr uint32_t MaximumPcapngBlockBytes = 16 * 1024 * 1024;
static constexpr uint32_t MaximumPcapPacketBytes = 1024 * 1024;
static constexpr uint32_t NanosecondsPerSecond = 1000000000U;
static constexpr uint32_t NanosecondsPerMicrosecond = 1000U;

void replayPcapng(std::istream& file, Engine& engine, const std::atomic<bool>& stopped)
{
    struct Interface
    {
        uint16_t link{};
        uint32_t snaplen{};
        uint8_t resolution{6};
        int64_t offset{};
    };
    std::vector<Interface> interfaces;
    std::vector<uint8_t> buffer;
    std::array<uint8_t, 8> header{};
    std::array<uint8_t, 4> trailer{};
    bool little = false, section = false, packetMonitorExport = false;
    uint64_t position = 0;
    std::optional<uint64_t> sectionEnd;
    int64_t lastUs = 0;
    auto word = [&little](Bytes data, size_t offset)
    {
        return little ? little32(data, offset) : be32(data, offset);
    };
    auto half = [&little](Bytes data, size_t offset) -> uint16_t
    {
        return little ? static_cast<uint16_t>(data[offset] | (data[offset + 1] << 8)) : be16(data, offset);
    };
    auto quad = [&word, &little](Bytes data, size_t offset) -> uint64_t
    {
        return little ? word(data, offset) | (uint64_t(word(data, offset + 4)) << 32) :
            (uint64_t(word(data, offset)) << 32) | word(data, offset + 4);
    };

    // Each section declares its own byte order and interface table; unknown blocks are streamed past.
    while (!stopped.load())
    {
        if (!file.read(reinterpret_cast<char*>(header.data()), header.size()))
        {
            if (!file.eof() || file.gcount() || (sectionEnd && position != *sectionEnd))
                throw std::runtime_error("Truncated PCAPNG block header or section");
            break;
        }
        const bool newSection = be32(header, 0) == PcapngSectionHeaderType;
        if (newSection)
        {
            if (!file.read(reinterpret_cast<char*>(trailer.data()), trailer.size()))
                throw std::runtime_error("Truncated PCAPNG section header");
            const auto magic = be32(trailer, 0);
            if (magic != PcapngByteOrderBig && magic != PcapngByteOrderLittle)
                throw std::runtime_error("Invalid PCAPNG byte order magic");
            little = magic == PcapngByteOrderLittle;
        }
        else if (!section)
            throw std::runtime_error("Expected a PCAPNG section header");
        const auto type = word(header, 0), length = word(header, 4);
        if (length < (newSection ? 28U : 12U) || length % 4 ||
            (sectionEnd && (newSection ? position != *sectionEnd : position + length > *sectionEnd)))
            throw std::runtime_error("Invalid PCAPNG block length or section boundary");
        position += length;
        const bool parsed = newSection || type == 1 || type == 2 || type == 3 || type == 6;
        if (parsed)
        {
            if (length > MaximumPcapngBlockBytes)
                throw std::runtime_error("PCAPNG packet or interface block exceeds the 16 MiB limit");
            buffer.resize(length - 12);
            const size_t prefix = newSection ? 4 : 0;
            if (newSection)
                std::ranges::copy(trailer, buffer.begin());
            file.read(reinterpret_cast<char*>(buffer.data() + prefix), buffer.size() - prefix);
        }
        else
            file.seekg(length - 12, std::ios::cur);
        if (!file || !file.read(reinterpret_cast<char*>(trailer.data()), trailer.size()))
            throw std::runtime_error("Truncated PCAPNG block");
        if (word(trailer, 0) != length)
            throw std::runtime_error("Mismatched PCAPNG block lengths");
        if (!parsed)
            continue;

        // Packet data and options have separate padding; never pass either padding or options to the decoder.
        size_t options = buffer.size(), packetOffset = 0;
        uint32_t captured = 0, original = 0, interfaceId = 0;
        uint64_t ticks = 0;
        if (newSection)
        {
            if (half(buffer, 4) != 1 || (half(buffer, 6) != 0 && half(buffer, 6) != 2))
                throw std::runtime_error("Unsupported PCAPNG section version");
            const auto size = quad(buffer, 8);
            sectionEnd.reset();
            if (size != UINT64_MAX)
            {
                if (size > INT64_MAX || size > UINT64_MAX - position || size % 4)
                    throw std::runtime_error("Invalid PCAPNG section length");
                sectionEnd = position + size;
            }
            if (section)
                engine.expire(lastUs, true);
            section = true;
            packetMonitorExport = false;
            interfaces.clear();
            lastUs = 0;
            options = 16;
        }
        else if (type == 1)
        {
            if (buffer.size() < 8 || interfaces.size() >= 65536)
                throw std::runtime_error("Invalid PCAPNG interface description or too many interfaces");
            interfaces.push_back({.link=half(buffer, 0), .snaplen=word(buffer, 4)});
            options = 8;
        }
        else
        {
            if (buffer.size() < (type == 3 ? 4U : 20U))
                throw std::runtime_error("Truncated PCAPNG packet header");
            interfaceId = type == 3 ? 0 : type == 2 ? half(buffer, 0) : word(buffer, 0);
            if (interfaceId >= interfaces.size())
                throw std::runtime_error("PCAPNG packet references an undefined interface");
            const auto snaplen = interfaces[interfaceId].snaplen;
            original = word(buffer, type == 3 ? 0 : 16);
            captured = type == 3 ? (snaplen ? std::min(snaplen, original) : original) : word(buffer, 12);
            packetOffset = type == 3 ? 4 : 20;
            if (captured > 1024 * 1024 || captured > original || (snaplen && captured > snaplen) ||
                captured > buffer.size() - packetOffset)
                throw std::runtime_error("Invalid PCAPNG packet length");
            options = packetOffset + ((size_t(captured) + 3) & ~size_t(3));
            if (options > buffer.size() || (type == 3 && options != buffer.size()))
                throw std::runtime_error("Invalid PCAPNG packet padding");
            if (type != 3)
                ticks = (uint64_t(word(buffer, 4)) << 32) | word(buffer, 8);
        }
        while (options < buffer.size())
        {
            if (buffer.size() - options < 4)
                throw std::runtime_error("Truncated PCAPNG option header");
            const auto code = half(buffer, options), size = half(buffer, options + 2);
            options += 4;
            const size_t padded = (size_t(size) + 3) & ~size_t(3);
            if (padded > buffer.size() - options || (!code && size))
                throw std::runtime_error("Invalid PCAPNG option length");
            if (!code)
                break;
            // The section's shb_userappl option identifies ETL exports from Windows Packet Monitor.
            if (newSection && code == 4)
                packetMonitorExport = std::string_view(reinterpret_cast<const char*>(buffer.data() + options),
                    size) == "Packet Monitor";
            if (type == 1 && (code == 9 || code == 14))
            {
                if (size != (code == 9 ? 1 : 8))
                    throw std::runtime_error("Invalid PCAPNG timestamp option");
                if (code == 9)
                    interfaces.back().resolution = buffer[options];
                else
                    interfaces.back().offset = std::bit_cast<int64_t>(quad(buffer, options));
            }
            options += padded;
        }
        if (!packetOffset)
            continue;

        // Convert arbitrary decimal or binary timestamp resolutions with integer precision and checked offsets.
        const auto& interface = interfaces[interfaceId];
        uint64_t micros = ticks;
        const auto exponent = interface.resolution & 0x7f;
        if (interface.resolution & 0x80)
        {
            const auto lower = (ticks & UINT32_MAX) * 1000000;
            const auto upper = (ticks >> 32) * 1000000 + (lower >> 32);
            const auto low = (upper << 32) | (lower & UINT32_MAX), high = upper >> 32;
            if (exponent < 64 && (high >> exponent))
                throw std::runtime_error("PCAPNG timestamp is out of range");
            micros = exponent >= 64 ? high >> (exponent - 64) :
                exponent ? (low >> exponent) | (high << (64 - exponent)) : low;
        }
        else if (exponent >= 6)
        {
            for (int digit = 6; digit < exponent && micros; ++digit)
                micros /= 10;
        }
        else
        {
            for (int digit = exponent; digit < 6; ++digit)
            {
                if (micros > uint64_t(INT64_MAX) / 10)
                    throw std::runtime_error("PCAPNG timestamp is out of range");
                micros *= 10;
            }
        }
        // Simple Packet Blocks have no timestamp, including any interface offset.
        const auto seconds = type == 3 ? 0 : interface.offset;
        if (micros > INT64_MAX || seconds < INT64_MIN / MicrosecondsPerSecond ||
            seconds > INT64_MAX / MicrosecondsPerSecond)
            throw std::runtime_error("PCAPNG timestamp is out of range");
        const auto offset = seconds * MicrosecondsPerSecond;
        if (offset > 0 && micros > uint64_t(INT64_MAX - offset))
            throw std::runtime_error("PCAPNG timestamp is out of range");
        const auto timestamp = static_cast<int64_t>(micros) + offset;

        // Keep replay within the journal's calendar range, including headroom for flow expiry and time deltas.
        constexpr int64_t MinimumTimestampUs = -62135596800000000LL;
        if (timestamp < MinimumTimestampUs || timestamp > MaximumTimestampUs)
            throw std::runtime_error("PCAPNG timestamp is out of range");
        if (interface.link != LinkTypeEthernet && interface.link != LinkTypeRaw &&
            interface.link != LinkTypeIpv4 && interface.link != LinkTypeIpv6)
            throw std::runtime_error("PCAPNG requires Ethernet, raw IPv4, or raw IPv6 packets");
        lastUs = std::max(lastUs, timestamp);
        // Only complete Packet Monitor Ethernet records can carry pre-segmentation TCP buffers.
        const auto origin = packetMonitorExport && type == 6 && interface.link == LinkTypeEthernet &&
            captured == original ? PacketOrigin::PacketMonitorExport : PacketOrigin::Wire;
        engine.packet(Bytes(buffer).subspan(packetOffset, captured),
            interface.link == LinkTypeEthernet ? PacketKind::Ethernet : PacketKind::Ip, timestamp, origin);
    }
    engine.expire(lastUs, true);
}

void replayPcap(const std::filesystem::path& path, Engine& engine, const std::atomic<bool>& stopped)
{
    // Replay shares the complete packet decoder and reassembly path with live capture.
    std::ifstream file(path, std::ios::binary);
    std::array<uint8_t, 24> header{};
    if (!file.read(reinterpret_cast<char*>(header.data()), header.size()))
        throw std::runtime_error("Could not read the PCAP header");
    const auto magic = be32(header, 0);
    if (magic == PcapngSectionHeaderType)
    {
        file.seekg(0);
        replayPcapng(file, engine, stopped);
        return;
    }
    const bool little = magic == PcapMagicLittleUs || magic == PcapMagicLittleNs;
    const bool nano = magic == PcapMagicBigNs || magic == PcapMagicLittleNs;
    if (!little && magic != PcapMagicBigUs && magic != PcapMagicBigNs)
        throw std::runtime_error("Expected a PCAP or PCAPNG capture");
    auto word = [little](Bytes data, size_t offset)
    {
        return little ? little32(data, offset) : be32(data, offset);
    };
    // The upper half of the link-type field carries optional frame check sequence information.
    const auto link = word(header, 20) & 0xffff;
    const bool ethernet = link == LinkTypeEthernet;
    if (!ethernet && link != LinkTypeRaw && link != LinkTypeIpv4 && link != LinkTypeIpv6)
        throw std::runtime_error("PCAP requires Ethernet, raw IPv4, or raw IPv6 packets");
    std::array<uint8_t, 16> record{};
    std::vector<uint8_t> buffer;
    int64_t lastUs = 0;
    while (!stopped.load() && file.read(reinterpret_cast<char*>(record.data()), record.size()))
    {
        const auto captured = word(record, 8);
        const auto original = word(record, 12);
        if (captured > MaximumPcapPacketBytes || captured > original)
            throw std::runtime_error("Invalid PCAP packet length");
        buffer.resize(captured);
        if (!file.read(reinterpret_cast<char*>(buffer.data()), captured))
            throw std::runtime_error("Truncated PCAP packet");
        const auto subseconds = word(record, 4);
        if (subseconds >= (nano ? NanosecondsPerSecond : static_cast<uint32_t>(MicrosecondsPerSecond)))
            throw std::runtime_error("Invalid PCAP timestamp");
        const auto timestamp = static_cast<int64_t>(word(record, 0)) * MicrosecondsPerSecond +
            subseconds / (nano ? NanosecondsPerMicrosecond : 1);
        lastUs = std::max(lastUs, timestamp);
        engine.packet(buffer, ethernet ? PacketKind::Ethernet : PacketKind::Ip, timestamp);
    }
    if (!stopped.load() && (!file.eof() || file.gcount() != 0))
        throw std::runtime_error("Truncated PCAP record header");
    engine.expire(lastUs, true);
}
}
