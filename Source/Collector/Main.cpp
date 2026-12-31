#include "Capture.h"
#include "../Shared/FileSecurity.h"
#include "HttpSpyStore.h"
#include "JournalWriter.h"
#include "KeyLog.h"
#include "LdapSpy.h"
#include "Proxy.h"
#include "Processes.h"
#include "Service.h"
#include "SpyControl.h"
#include "Storage.h"
#include "Telemetry.h"
#include "Configuration.h"

#include <array>
#include <atomic>
#include <iostream>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace Cipherazzi
{
namespace MainDetail
{
std::atomic<bool> Stopped{};

BOOL WINAPI controlHandler(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT && event != CTRL_CLOSE_EVENT)
        return FALSE;
    Stopped.store(true);
    return TRUE;
}

void printHelp()
{
    std::cout <<
        "Cipherazzi Network Cryptography Collector\n\n"
        "  Cipherazzi.Collector.exe --db <file> [--duration <seconds>]\n"
        "  Cipherazzi.Collector.exe --db <file> --replay <capture.pcap|capture.pcapng>\n"
        "  Cipherazzi.Collector.exe --list-sources\n"
        "  Cipherazzi.Collector.exe --install [--db <file>] [capture options]\n"
        "  Cipherazzi.Collector.exe --uninstall\n\n"
        "Options:\n"
        "  --config <file>    Load JSON command options; relative paths resolve beside the file\n"
        "  --replace-schema <n> Overwrite --db only if it is a Cipherazzi journal with incompatible schema n\n"
        "  --endpoint-only    Collect endpoint evidence without packet capture\n"
        "  --source <id>       Capture a specific Packet Monitor component; repeatable\n"
        "  --loopback-only     Capture same-host IP traffic using the packaged signed driver\n"
        "  --no-loopback       Capture network sources without same-host traffic\n"
        "  --max-flows <n>     Maximum tracked connections (default 32768)\n"
        "  --buffer-mb <n>     Reassembly memory budget (default 128 MiB)\n"
        "  --retention-days <n> Retain completed metadata for 30 days by default; 0 disables age cleanup\n"
        "  --retention-mb <n>  Target live journal size (default 512 MiB); 0 disables size cleanup\n"
        "  --replication-required Protect metadata until a relay acknowledges upload\n"
        "  --no-process       Disable local process attribution\n\n"
        "  --no-http          Disable general HTTP monitoring; retain authentication and tunnel evidence\n"
        "  --classify-raw     Flag high-entropy unknown TCP/UDP samples as possible encryption\n\n"
        "  --httpspy         Decode HTTP and HTTPS requests and responses (HTTP Spy) into <db folder>\\HttpSpy\n"
        "  --keylog <file>    Read exported TLS secrets; tail the file during passive live capture\n"
        "  --httpspy-host <pattern> Intercept matching SNI/IP only; * and ? wildcards; repeatable\n"
        "  --httpspy-process <name/pid> Intercept matching processes only; repeatable\n"
        "  --httpspy-port <ports> Intercept comma-separated HTTPS ports (default 443)\n"
        "  --httpspy-body-kb <n> Keep up to n KiB of each body (default 64); 0 keeps headers only\n"
        "  --httpspy-credentials Keep cookies, Authorization, and token header values (masked by default)\n"
        "  --httpspy-retention-days <n> Keep decoded messages 7 days by default; 0 disables age cleanup\n"
        "  --httpspy-retention-mb <n> Target decoded message store size (default 1024 MiB); 0 disables\n\n"
        "  --schannel         Subscribe to Schannel, CAPI2 and SMB over QUIC client events\n"
        "  --ldap-spy-pid <pid> Trace LDAP operations from one Windows LDAP client process (LDAP Spy)\n"
        "  --jfr-directory <dir> Watch atomic Java Flight Recorder JSON exports\n"
        "  --endpoint-directory <dir> Watch atomic TLS/raw socket JSON reports\n"
        "  --import-jfr <file> Import a JFR JSON export without packet capture\n\n"
        "Service installation requires elevation, copies the executable into System32, and starts\n"
        "the Cipherazzi service with automatic startup under LocalSystem. The default service\n"
        "journal is ProgramData\\Cipherazzi\\capture.db; --db persists an absolute custom path.\n"
        "Use sc.exe start Cipherazzi / sc.exe stop Cipherazzi to control the service.\n"
        "Uninstall preserves journals and logs. A running installer image is retired until reboot.\n"
        "Restart the service to apply changes to --config. Uninstall before replacing its binary or CLI options.\n\n"
        "Live capture requires an elevated console. When Packet Monitor streaming is unavailable, the signed\n"
        "WinDivert captures TCP, UDP, GRE, L2TP and SCTP on all interfaces, including in network-only mode.\n"
        "Use --list-sources for available capture layers.\n"
        "Observes SSL 3.0 and TLS 1.0-1.3 over TCP, including STARTTLS on any port.\n"
        "Observes QUIC v1/v2 and draft 27-34 Initial hellos, Retry, SMB ALPN offers and Google QUIC CHLO.\n"
        "Observes SSH 1.x keys and cipher negotiation, SCTP, RDP-UDP, PPTP, L2TP and MACsec metadata.\n"
        "Observes initial SSH 2.0 identification, algorithm negotiation, and NEWKEYS messages.\n"
        "Records supported visible SSH host-key metadata without establishing host trust.\n"
        "Observes UDP WireGuard handshakes, IKEv1 exchanges, IKEv2 SA_INIT, and clear OpenVPN control TLS.\n"
        "Supports OpenVPN TCP, SMB negotiation, RDP security exchange, and TDS-wrapped TLS.\n"
        "Observes HTTP/1.x and cleartext HTTP/2 metadata, clear authentication, and HTTP upgrades on any TCP port.\n"
        "Observes DCE/RPC bind protection and SMTP, IMAP, POP3, and FTP logins.\n"
        "Supports SMB NetBIOS, compressed framing, and SMB Direct over iWARP/RoCE.\n"
        "Records visible DTLS-SRTP profiles; media use and authentication remain unverified.\n"
        "VPN authentication, tunnel completion, and encrypted data are not established.\n"
        "Raw classification is optional; compression and random data can also have high entropy.\n"
        "Samples below 4096 bytes are not classified; raw cipher and key size remain unknown.\n"
        "Records server hello selections, not proof of a completed handshake.\n"
        "Observes DTLS 1.0/1.2/1.3 cleartext hellos, cookies, and bounded handshake fragments.\n"
        "Reassembles complete IPv4/IPv6 fragments; rejects conflicting or overlapping fragments.\n"
        "Tracks QUIC paths by visible IDs; encrypted ID rotation and path validation are unknown.\n"
        "Observes SSL 2.0 hellos, cipher choices, and errors at connection start or after STARTTLS.\n"
        "ECH inner SNI and TLS 1.3 selected ALPN are encrypted and cannot be read.\n"
        "Live capture includes network sources and same-host IP traffic by default.\n"
        "The signed loopback driver starts on demand with administrator privileges.\n"
        "Process attribution is best effort; missing packets leave incomplete evidence.\n"
        "Endpoint adapter directories must be writable only by trusted reporters.\n"
        "LDAP Spy uses Windows LDAP client events for LDAPS, StartTLS, and SASL-sealed sessions.\n"
        "It records operations from the selected local process as they occur.\n"
        "Adapter results retain provider provenance; the collector does not independently validate trust.\n"
        "Retention protects active flows and every registered relay's pending uploads.\n"
        "A protected backlog may exceed the size target; retention_state reports blocked cleanup.\n"
        "Without --keylog, live HTTP Spy intercepts selected IPv4/IPv6 TCP ports (default 443). It trusts a temporary\n"
        "root certificate in the machine Trusted Root store (removed on exit), validates each real server's\n"
        "certificate, terminates TLS 1.2 with the client, and relays HTTP/1.1. Applications that pin certificates or\n"
        "present client certificates can refuse interception. Host/process mismatches retain their original TLS.\n"
        "With --keylog, live capture and replay open TLS 1.2/1.3, HTTP/2, and HTTP/3 over QUIC v1/v2 without\n"
        "interception. Live capture tails the file; it may be created after capture starts. Use SSLKEYLOGFILE in the\n"
        "target application's environment before launch. HTTP/3 includes server push and accepted 0-RTT requests\n"
        "when the key log contains CLIENT_EARLY_TRAFFIC_SECRET. Key-log inspection preserves pinning and mutual TLS.\n"
        "It requires application-exported secrets for TLS 1.2/1.3. Decoded messages can contain\n"
        "credentials and personal data. An elevated collector restricts store access to Administrators and SYSTEM.\n"
        "Persists protocol metadata, sample statistics, and public certificates. Press Ctrl+C to drain and stop.\n";
}

struct Options
{
    std::filesystem::path database = L"cipherazzi.db";
    int replaceSchema = 0;
    std::filesystem::path replay;
    std::vector<uint32_t> sources;
    EngineLimits limits;
    RetentionLimits retention;
    uint64_t duration = 0;
    bool list = false;
    bool process = true;
    bool service = false;
    bool schannel = false;
    uint32_t ldapSpyPid{};
    bool httpSpy = false;
    std::filesystem::path keylog;
    HttpSpyOptions plus;
    ProxyTargets targets;
    bool targeted{};
    int httpDays = static_cast<int>(DefaultHttpSpyDays);
    uint64_t httpMegabytes = DefaultHttpSpyMegabytes;
    std::filesystem::path javaDirectory;
    std::filesystem::path javaImport;
    std::filesystem::path endpointDirectory;
    bool endpointOnly = false;
    CaptureMode captureMode = CaptureMode::Combined;
};

void collect(const Options& options)
{
    Counters counters;
    std::unique_ptr<Processes> processes;
    if (options.process && options.replay.empty())
        processes = std::make_unique<Processes>(counters);
    serviceProgress(ServicePhase::Starting);
    std::cout << "Opening database: " << utf8(std::filesystem::absolute(options.database).wstring()) << std::endl;

    // Report the provider that will supply network traffic in both the console and the journal.
    const auto mode = options.captureMode;
    const bool fallback = mode != CaptureMode::Loopback && options.replay.empty() && !options.endpointOnly &&
        !Capture::packetMonitorAvailable();
    if (fallback && options.sources.empty())
        std::cout << "Packet Monitor streaming is unavailable. Using WinDivert for network IP traffic on all "
            "interfaces." << std::endl;
    const auto captureSource = mode == CaptureMode::Loopback ? "Loopback / WinDivert / TCP+UDP+GRE+L2TP+SCTP" :
        fallback ? (mode == CaptureMode::Network ? "WinDivert network / TCP+UDP+GRE+L2TP+SCTP" :
            "WinDivert network + loopback / TCP+UDP+GRE+L2TP+SCTP") :
        mode == CaptureMode::Network ? "Packet Monitor / TCP+UDP+IPsec+GRE+L2TP+SCTP+MACsec" :
        "Packet Monitor + WinDivert loopback / TCP+UDP+IPsec+GRE+L2TP+SCTP+MACsec";
    IpsecAssociations associations;

    // A supplied key log selects passive decryption; otherwise live HTTP Spy intercepts TLS.
    KeyLog keys;
    std::unique_ptr<HttpSpy> plus;
    Proxy proxy;
    std::atomic<bool> proxyUsed{};
    bool httpActive = options.httpSpy;
    const auto journal = std::filesystem::absolute(options.database).lexically_normal();
    HttpSpyStorage httpStorage{HttpSpyStore::pathFor(journal), {}, options.httpDays,
        options.httpMegabytes * 1024 * 1024};
    if (options.httpSpy && (!options.replay.empty() || !options.keylog.empty()))
    {
        constexpr int64_t LiveSecretWaitUs = 5 * MicrosecondsPerSecond;
        auto passiveOptions = options.plus;
        if (options.replay.empty())
            passiveOptions.secretWaitUs = LiveSecretWaitUs;
        plus = std::make_unique<HttpSpy>(passiveOptions, keys, [&]
        {
            if (options.replay.empty())
                keys.tail(options.keylog);
        });
        httpStorage.statistics = [&plus]
        {
            return std::array<uint64_t, 7>{plus->tlsFlows, plus->decoded, plus->withoutSecrets, plus->unsupported,
                plus->failed, plus->exchanges, plus->keys().count()};
        };
        if (options.keylog.empty())
            std::cout << "No key log was supplied; only cleartext HTTP can be decoded." << std::endl;
        else if (!options.replay.empty())
            keys.load(options.keylog);
        else
        {
            keys.tail(options.keylog);
            std::cout << "HTTP Spy passive capture; tailing TLS key log: " << utf8(options.keylog.wstring())
                << std::endl;
        }
    }
    else
        httpStorage.statistics = [&proxy]
        {
            return std::array<uint64_t, 7>{proxy.connections, proxy.intercepted, 0, 0, proxy.failed,
                proxy.exchanges, 0};
        };

    // Replace an incompatible journal only after the launch and capture options have been accepted.
    if (options.replaceSchema)
        JournalWriter::replaceSchema(options.database, options.replaceSchema);
    Storage storage(options.database, counters, (options.endpointOnly ? "Endpoint telemetry" :
        options.replay.empty() ? captureSource : "PCAP: " + utf8(options.replay.wstring())) +
        (options.httpSpy ? (options.replay.empty() && options.keylog.empty() && !options.endpointOnly ?
            "; HTTP Spy proxy" : "; HTTP Spy passive") : "") +
        (options.ldapSpyPid ? "; LDAP Spy PID " + std::to_string(options.ldapSpyPid) : ""),
        processes ? processes->status() : "Process attribution disabled for this session",
        options.replay.empty() ? Storage::Enricher([&](Observation& observation)
        {
            if (processes)
            {
                if (proxyUsed.load()) proxy.attribute(observation, *processes);
                else processes->recheck(observation);
            }
            associations.enrich(observation);
        }) : Storage::Enricher{}, options.retention, processes != nullptr,
        processes ? Storage::OwnerChanges([&] { return processes->changes(); }) : Storage::OwnerChanges{},
        options.httpSpy ? httpStorage : HttpSpyStorage{});
    if (plus)
        plus->sink([&](HttpExchange exchange) { storage.enqueue(std::move(exchange), !options.replay.empty()); });

    // Stop connection workers before unwinding their sink, even if the final capture drain fails.
    struct StopProxy
    {
        Proxy& proxy;
        ~StopProxy() { proxy.stop(); }
    } stopProxy{proxy};

    // Use the collector's launch settings for every activation. The Viewer cannot supply paths or change retention.
    auto startProxy = [&]
    {
        proxy.start(options.plus,
            [&](HttpExchange exchange) { storage.enqueue(std::move(exchange), false); },
            options.targets, processes.get());
        proxyUsed = true;
        collectorLog("HTTP Spy proxy active; root CA installed in machine Trusted Root store.");
    };
    Telemetry telemetry(storage, counters, options.schannel, options.javaDirectory, options.endpointDirectory);
    uint64_t ldapSequence{};
    std::unique_ptr<LdapSpy> ldapSpy;
    auto startLdap = [&](uint32_t pid)
    {
        ldapSpy = std::make_unique<LdapSpy>(storage, counters, pid, ldapSequence);
        collectorLog("LDAP Spy is tracing process " + std::to_string(pid) + ".");
    };
    if (options.ldapSpyPid)
        startLdap(options.ldapSpyPid);
    serviceProgress(ServicePhase::Starting);
    Engine engine(counters, [&](Observation observation)
    {
        storage.enqueue(std::move(observation), !options.replay.empty());
    }, options.limits);
    engine.httpSpy(plus.get());

    // Drain queued ETW events before persisting final process ownership and loss counters.
    auto stopSources = [&]
    {
        proxy.stop();
        if (processes)
            processes->stop();
        if (ldapSpy)
            ldapSpy->stop();
        telemetry.stop();
        serviceProgress(ServicePhase::Stopping);
    };
    try
    {
        // Signal the Viewer only after the journal and any live capture sources are ready.
        auto signalReady = []
        {
            const auto name = L"Local\\Cipherazzi-Ready-" + std::to_wstring(GetCurrentProcessId());
            return std::unique_ptr<void, decltype(&CloseHandle)>(
                CreateEventW(nullptr, TRUE, TRUE, name.c_str()), CloseHandle);
        };
        if (!options.replay.empty())
        {
            const auto ready = signalReady();
            replayPcap(options.replay, engine, Stopped);
        }
        else
        {
            if (httpActive && !plus)
                startProxy();
            std::unique_ptr<Capture> capture;
            if (!options.endpointOnly)
            {
                std::cout << "Starting packet capture..." << std::endl;
                capture = std::make_unique<Capture>(engine, counters, options.sources, mode);
                capture->check();
            }

            // Only elevated live collectors can start either trace. A missing control channel must not end capture.
            std::optional<SpyControl> control;
            if (FileSecurity::administrator())
            {
                try { control.emplace(storage.runId()); }
                catch (const std::exception& error) { collectorLog(error.what()); }
            }
            uint64_t revision{};
            auto handle = [&](const Json& request)
            {
                const auto& action = request.at("Action").string();
                if (action != "Status")
                {
                    // Reject stale commands after another Viewer changed a trace or the LDAP process exited.
                    if (request.at("Revision").get<uint64_t>() != revision)
                        throw std::runtime_error("Spy settings changed. Check the current state and try again.");
                    if (action == "EnableHttp" || action == "DisableHttp")
                    {
                        const bool enable = action == "EnableHttp";
                        if (!capture)
                            throw std::runtime_error("HTTP Spy requires packet capture.");
                        if (enable == httpActive)
                            throw std::runtime_error("HTTP Spy is already in the requested state.");
                        if (plus)
                        {
                            if (enable)
                                keys.tail(options.keylog);
                            capture->httpSpy(enable ? plus.get() : nullptr);
                            collectorLog(enable ? "HTTP Spy passive capture enabled." : "HTTP Spy stopped.");
                        }
                        else if (enable)
                        {
                            storage.openHttp(httpStorage, std::string(captureSource) + "; HTTP Spy proxy");
                            startProxy();
                        }
                        else
                        {
                            proxy.stop();
                            collectorLog("HTTP Spy proxy stopped.");
                        }
                        httpActive = enable;
                    }
                    else if (action == "EnableLdap" && !ldapSpy)
                    {
                        const auto pid = request.at("Pid").get<uint32_t>();
                        if (!pid)
                            throw std::runtime_error("Enter the process ID of a running LDAP client.");
                        startLdap(pid);
                    }
                    else if (action == "DisableLdap" && ldapSpy)
                    {
                        ldapSpy.reset();
                        collectorLog("LDAP Spy stopped.");
                    }
                    else
                        throw std::runtime_error("Invalid spy control request.");
                    ++revision;
                }
                return Json{{"Journal", utf8(journal.wstring())}, {"Revision", revision}, {"Service", options.service},
                    {"EndpointOnly", options.endpointOnly}, {"Http", httpActive}, {"Passive", bool(plus)},
                    {"Credentials", options.plus.credentials}, {"LdapPid", ldapSpy ? ldapSpy->pid() : 0U}};
            };
            storage.check();
            serviceProgress(ServicePhase::Running);
            const auto ready = signalReady();
            std::cout << (options.endpointOnly ? "Collecting endpoint telemetry. " :
                "Capturing TLS, HTTP, SSH, VPN, and QUIC Initial handshakes. ")
                << (options.service ? "Stop using Services.\n" : "Press Ctrl+C to stop.\n")
                << (processes ? processes->status() : "Process attribution disabled") << std::endl;
            constexpr ULONGLONG SourceRefreshIntervalMs = 10000;
            constexpr ULONGLONG StatusReportIntervalMs = 5000;
            constexpr auto MainLoopPollInterval = std::chrono::milliseconds(100);
            const auto started = GetTickCount64();
            auto refresh = started + SourceRefreshIntervalMs;
            auto report = started + StatusReportIntervalMs;
            while (!Stopped.load() && (!options.duration || GetTickCount64() - started < options.duration * 1000))
            {
                std::this_thread::sleep_for(MainLoopPollInterval);
                if (processes && capture)
                    processes->flush();
                if (httpActive && plus)
                    keys.tail(options.keylog);
                if (capture)
                    capture->check();
                if (httpActive && !plus)
                    proxy.check();
                if (ldapSpy)
                {
                    ldapSpy->check();
                    if (ldapSpy->targetExited())
                    {
                        ldapSpy.reset();
                        ++revision;
                        collectorLog("LDAP Spy stopped because its target process exited.");
                        if (options.endpointOnly && !options.schannel && options.javaDirectory.empty() &&
                            options.endpointDirectory.empty())
                            break;
                    }
                }
                storage.check();
                if (control && !Stopped.load())
                    control->poll(handle);
                const auto tick = GetTickCount64();
                if (tick >= refresh)
                {
                    if (capture)
                        capture->refreshSources();
                    refresh = tick + SourceRefreshIntervalMs;
                }
                if (!options.service && tick >= report)
                {
                    std::cout << "Packets " << counters.packets << ", observations " << counters.observations
                        << ", capture/queue losses " << counters.captureLost + counters.queueLost << '\n';
                    report = tick + StatusReportIntervalMs;
                }
            }
            serviceProgress(ServicePhase::Stopping);
            if (capture)
            {
                if (httpActive && plus)
                    keys.tail(options.keylog);
                capture->stop();
                capture->check();
            }
        }

        serviceProgress(ServicePhase::Stopping);
        stopSources();
        storage.finish();
    }
    catch (const std::exception& error)
    {
        serviceProgress(ServicePhase::Stopping);
        engine.expire(nowUs(), true);
        stopSources();
        storage.finish(std::string("failed: ") + error.what());
        throw;
    }
    std::cout << "Saved metadata. Packets: " << counters.packets << "; Observations: " << counters.observations
        << "; Capture Losses: " << counters.captureLost << "; Queue Losses: " << counters.queueLost
        << "; Storage Losses: " << counters.storageLost << '\n';
    if (plus)
        std::cout << "HTTP Spy: " << plus->exchanges << " messages from " << plus->decoded << " of " << plus->tlsFlows
            << " TLS connections; without logged secrets " << plus->withoutSecrets << ", unsupported "
            << plus->unsupported << ", failed " << plus->failed << ".\n";
    if (proxyUsed)
    {
        std::cout << "HTTP Spy: " << proxy.exchanges << " messages; " << proxy.intercepted << " intercepted, "
            << proxy.relayed << " relayed, " << proxy.failed << " failed.\n";
        for (const auto& failure : proxy.failures())
            std::cout << "HTTP Spy Not Intercepted: " << failure << '\n';
    }
}

int run(int argc, wchar_t** argv)
{
    const auto arguments = configurationArguments({argv, static_cast<size_t>(argc)});
    Options options;
    bool install = false, uninstall = false, databaseSpecified = false, httpSpyExplicit = false;
    int serviceActions = 0;
    for (size_t i = 1; i < arguments.size(); ++i)
    {
        const auto& arg = arguments[i];
        if (arg == L"--help" || arg == L"-h")
        {
            printHelp();
            return 0;
        }
        if (arg == L"--list-sources")
            options.list = true;
        else if (arg == L"--no-process")
            options.process = false;
        else if (arg == L"--no-http")
            options.limits.http = false;
        else if (arg == L"--classify-raw")
            options.limits.raw = true;
        else if (arg == L"--schannel")
            options.schannel = true;
        else if (arg == L"--endpoint-only")
            options.endpointOnly = true;
        else if (arg == L"--httpspy")
            options.httpSpy = true;
        else if (arg == L"--httpspy-credentials")
        {
            options.plus.credentials = true;
            httpSpyExplicit = true;
        }
        else if (arg == L"--loopback-only" || arg == L"--no-loopback")
        {
            if (options.captureMode != CaptureMode::Combined)
                throw std::runtime_error("Choose one loopback capture mode");
            options.captureMode = arg == L"--loopback-only" ? CaptureMode::Loopback : CaptureMode::Network;
        }
        else if (arg == L"--replication-required")
            options.retention.replicationRequired = true;
        else if (arg == L"--install" || arg == L"--uninstall" || arg == L"--service")
        {
            install = arg == L"--install";
            uninstall = arg == L"--uninstall";
            options.service = arg == L"--service";
            if (++serviceActions > 1)
                throw std::runtime_error("Choose one service operation");
        }
        else
        {
            constexpr std::wstring_view valued[]{L"--db", L"--replay", L"--endpoint-directory", L"--jfr-directory",
                L"--import-jfr", L"--duration", L"--source", L"--max-flows", L"--buffer-mb", L"--retention-days",
                L"--retention-mb", L"--keylog", L"--httpspy-body-kb", L"--httpspy-retention-days",
                L"--httpspy-retention-mb", L"--httpspy-host", L"--httpspy-process", L"--httpspy-port",
                L"--replace-schema", L"--ldap-spy-pid"};
            if (std::ranges::find(valued, arg) == std::end(valued))
                throw std::runtime_error("Unknown option: " + utf8(arg) + "; use --help");
            if (++i == arguments.size())
                throw std::runtime_error("Missing option value; use --help");
            const auto& value = arguments[i];
            if (value.empty())
                throw std::runtime_error("Option values cannot be empty");
            if (arg == L"--db")
            {
                options.database = value;
                databaseSpecified = true;
            }
            else if (arg == L"--replay")
                options.replay = value;
            else if (arg == L"--endpoint-directory")
                options.endpointDirectory = std::filesystem::absolute(value).lexically_normal();
            else if (arg == L"--jfr-directory")
                options.javaDirectory = std::filesystem::absolute(value).lexically_normal();
            else if (arg == L"--import-jfr")
                options.javaImport = value;
            else if (arg == L"--keylog")
                options.keylog = value;
            else if (arg == L"--ldap-spy-pid")
            {
                if (value.size() > 10 || value.find_first_not_of(L"0123456789") != std::wstring::npos)
                    throw std::runtime_error("LDAP Spy requires one positive process ID");
                const auto pid = std::stoull(value);
                if (!pid || pid > UINT32_MAX || options.ldapSpyPid)
                    throw std::runtime_error("LDAP Spy requires one positive process ID");
                options.ldapSpyPid = static_cast<uint32_t>(pid);
            }
            else if (arg == L"--httpspy-host" || arg == L"--httpspy-process" || arg == L"--httpspy-port")
            {
                constexpr size_t MaximumTargetArgumentLength = 1024;
                const auto text = utf8(value);
                if (text.size() > MaximumTargetArgumentLength || std::ranges::any_of(text, [&](unsigned char c)
                    { return c < 32 || (c == ' ' && arg != L"--httpspy-process"); }))
                    throw std::runtime_error("HTTP Spy targets must be nonempty names, patterns, PIDs, or ports");
                if (arg == L"--httpspy-port")
                    options.targets.setPorts(text);
                else
                    (arg == L"--httpspy-host" ? options.targets.hosts : options.targets.processes).push_back(text);
                options.targeted = true;
            }
            else
            {
                constexpr uint64_t MaximumOptionInteger = 1000000000;
                constexpr uint64_t MaximumFlowsOption = 1000000;
                constexpr uint64_t MaximumBufferMegabytes = 4096;
                constexpr uint64_t MaximumRetentionDays = 36500;
                constexpr uint64_t MaximumRetentionMegabytes = 1048576;
                constexpr uint64_t MaximumBodyKilobytes = 16384;
                if (value.find_first_not_of(L"0123456789") != std::wstring::npos)
                    throw std::runtime_error("Expected a whole number for " + utf8(arg));
                const auto number = value.size() > 10 ? UINT64_MAX : std::stoull(value);
                if ((number == 0 && arg != L"--retention-days" && arg != L"--retention-mb" &&
                    !arg.starts_with(L"--httpspy-")) || number > MaximumOptionInteger)
                    throw std::runtime_error("Option value is out of range");
                if (arg == L"--duration")
                    options.duration = number;
                else if (arg == L"--replace-schema")
                    options.replaceSchema = static_cast<int>(number);
                else if (arg == L"--source")
                    options.sources.push_back(static_cast<uint32_t>(number));
                else if (arg == L"--max-flows" && number <= MaximumFlowsOption)
                    options.limits.flows = static_cast<size_t>(number);
                else if (arg == L"--buffer-mb" && number <= MaximumBufferMegabytes)
                    options.limits.bytes = static_cast<size_t>(number * 1024 * 1024);
                else if (arg == L"--retention-days" && number <= MaximumRetentionDays)
                    options.retention.days = static_cast<uint32_t>(number);
                else if (arg == L"--retention-mb" && number <= MaximumRetentionMegabytes)
                    options.retention.bytes = number * 1024 * 1024;
                else if (arg == L"--httpspy-body-kb" && number <= MaximumBodyKilobytes)
                {
                    options.plus.bodyBytes = static_cast<size_t>(number * 1024);
                    httpSpyExplicit = true;
                }
                else if (arg == L"--httpspy-retention-days" && number <= MaximumRetentionDays)
                {
                    options.httpDays = static_cast<int>(number);
                    httpSpyExplicit = true;
                }
                else if (arg == L"--httpspy-retention-mb" && number <= MaximumRetentionMegabytes)
                {
                    options.httpMegabytes = number;
                    httpSpyExplicit = true;
                }
                else
                    throw std::runtime_error("Option value is out of range: " + utf8(arg));
            }
        }
    }
    if (options.replaceSchema && (!databaseSpecified || serviceActions || options.list || !options.javaImport.empty()))
        throw std::runtime_error("--replace-schema requires --db and a standalone capture or replay");
    if (options.captureMode != CaptureMode::Combined && (options.endpointOnly || !options.replay.empty() ||
        !options.javaImport.empty() || options.list))
        throw std::runtime_error("Loopback capture options require live packet collection");
    if (options.captureMode == CaptureMode::Loopback && !options.sources.empty())
        throw std::runtime_error("Loopback-only capture cannot select network sources");
    if (!options.httpSpy && (!options.keylog.empty() || options.plus.credentials || httpSpyExplicit))
        throw std::runtime_error("HTTP Spy options require --httpspy");
    if (options.targeted && (!options.httpSpy || !options.keylog.empty() || !options.replay.empty()))
        throw std::runtime_error("HTTP Spy target filters apply to live interception without --keylog");
    if (options.httpSpy && (options.endpointOnly || options.list || !options.javaImport.empty()))
        throw std::runtime_error("HTTP Spy decodes captured or replayed packets and cannot be combined with "
            "endpoint-only collection, source listing, or JFR import");
    if (options.ldapSpyPid &&
        (serviceActions || !options.replay.empty() || options.list || !options.javaImport.empty()))
        throw std::runtime_error("LDAP Spy requires a live standalone capture");
    const bool hasEndpointSource = options.ldapSpyPid || options.schannel || !options.javaDirectory.empty() ||
        !options.endpointDirectory.empty();
    if (options.endpointOnly && (!options.replay.empty() || options.list || !options.javaImport.empty() ||
        !options.sources.empty() || !hasEndpointSource))
        throw std::runtime_error("Endpoint-only mode requires an endpoint source and cannot capture or replay packets");
    if (uninstall)
    {
        if (arguments.size() != 2)
            throw std::runtime_error("--uninstall does not accept capture options");
        uninstallService();
        return 0;
    }
    if (install || options.service)
    {
        if (!options.replay.empty() || options.duration || options.list || !options.javaImport.empty())
            throw std::runtime_error("Service mode requires continuous live capture; "
                "replay, duration, and listing are unavailable");
        options.database = databaseSpecified ? std::filesystem::absolute(options.database).lexically_normal() :
            serviceDatabase();
        if (install)
        {
            // Preserve the configuration reference so every service start reads current settings.
            std::vector<std::wstring> persisted;
            for (int index = 1; index < argc; ++index)
            {
                const std::wstring_view argument = argv[index];
                if (argument == L"--install")
                    continue;
                persisted.emplace_back(argument);
                if (argument == L"--config" || argument == L"--db" || argument == L"--jfr-directory" ||
                    argument == L"--endpoint-directory" || argument == L"--keylog")
                    persisted.push_back(std::filesystem::absolute(argv[++index]).lexically_normal().wstring());
            }
            installService(persisted);
            return 0;
        }
        collect(options);
        return 0;
    }
    if (!options.javaImport.empty())
    {
        if (!options.replay.empty() || options.list || options.schannel || !options.javaDirectory.empty() ||
            !options.endpointDirectory.empty() || options.duration)
            throw std::runtime_error("JFR import cannot be combined with capture options");
        Counters counters;
        Storage storage(options.database, counters, "Java Flight Recorder import", "PID from export, when supplied",
            {}, options.retention);
        const auto count = Telemetry::importJava(options.javaImport, storage);
        storage.finish();
        std::cout << "Imported " << count << " endpoint events.\n";
        return 0;
    }
    if (((options.replay.empty() && !options.endpointOnly) || options.list || options.ldapSpyPid) &&
        !FileSecurity::administrator())
        throw std::runtime_error("Live capture requires administrator privileges. Run from an elevated console.");
    if (options.list)
    {
        Capture::listSources();
        return 0;
    }
    SetConsoleCtrlHandler(controlHandler, TRUE);
    collect(options);
    return 0;
}
}
using namespace MainDetail;
}

int wmain(int argc, wchar_t** argv)
{
    std::wstring report;
    try
    {
        // The Viewer owns a per-launch diagnostic buffer that survives the collector's console.
        if (argc >= 3 && std::wstring_view(argv[argc - 2]) == L"--viewer-report")
        {
            report = L"Local\\Cipherazzi-Report-" + std::wstring(argv[argc - 1]);
            argc -= 2;
        }

        // Register with SCM before reading service configuration or starting capture workers.
        if (std::any_of(argv + 1, argv + argc,
            [](const wchar_t* argument) { return std::wstring_view(argument) == L"--service"; }))
            return Cipherazzi::runService(Cipherazzi::Stopped, [&] { Cipherazzi::run(argc, argv); });
        return Cipherazzi::run(argc, argv);
    }
    catch (const std::exception& error)
    {
        if (!report.empty())
        {
            constexpr size_t ReportBytes = 4096;
            const std::unique_ptr<void, decltype(&CloseHandle)> mapping(
                OpenFileMappingW(FILE_MAP_WRITE, FALSE, report.c_str()), CloseHandle);
            if (mapping)
            {
                const std::unique_ptr<void, decltype(&UnmapViewOfFile)> view(
                    MapViewOfFile(mapping.get(), FILE_MAP_WRITE, 0, 0, ReportBytes), UnmapViewOfFile);
                if (view)
                    strncpy_s(static_cast<char*>(view.get()), ReportBytes, error.what(), _TRUNCATE);
            }
        }
        std::cerr << "Cipherazzi: " << error.what() << '\n';
        return 1;
    }
}
