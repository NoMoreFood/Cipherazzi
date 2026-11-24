# Verification and performance checks

Run commands from the repository root unless a different directory is specified. Use isolated output directories and disposable database/VM targets. The test tools produce journals, logs, JSON results, and screenshots under `Build/Temp/Work` or the supplied output path; inspect both exit status and artifacts.

Native collector checks live in [native](Native/), and Python integration harnesses and fixture generators live in [integration](Integration/). The managed test projects, [clients](Clients/), [fixtures](Fixtures/), and [lab automation](Lab/) have separate directories.

## Build and native checks

`Build\Build.ps1` builds the native and managed projects, then runs offline checks against fresh generated journals:

```powershell
.\Build\Build.ps1
.\Build\Build.ps1 -UiTests
```

The default checks cover native parsers and filesystem safeguards, endpoint evidence, policies, certificate inventory, baseline persistence, investigation and paging, SQLite cancellation, and publishing through local TCP/TLS receivers. Python 3.12 or newer generates the replay and migration fixtures. Checks use a unique `Build/Temp/Work/checks-*` directory, removed on success and retained on failure. Run an individual harness with a chosen output directory to keep successful results. `-UiTests` also checks viewer refresh, protocol rendering, and scaled layouts on an interactive Windows desktop. Remote database, live capture, and actual installation workflows remain separate lab checks.

To repeat checks without rebuilding, or run only the native suite:

```powershell
.\Build\Verify.ps1 -Configuration Release -UiTests
.\Build\Temp\bin\Release\Cipherazzi.Tests.exe
```

For AddressSanitizer checks, use a Visual Studio Developer PowerShell with MSBuild on PATH. The sanitizer runtime must be available on PATH, as in the developer shell:

```powershell
msbuild .\Test\Native\Cipherazzi.Tests.vcxproj /restore /t:Rebuild /m /p:Configuration=Release /p:Platform=x64 `
    /p:EnableASAN=true
.\Build\Temp\bin\Release\Cipherazzi.Tests.exe
```

This replaces the normal native outputs. Run `Build\Build.ps1 -Rebuild` before publishing regular binaries.

These checks use the same tools as the build. [Build requirements](../Build/README.md#requirements).

## Actual TLS exchanges and replay

[Integration.py](Integration/Integration.py) requires Python, an OpenSSL executable, a JDK `java.exe` capable of source-file execution, the .NET SDK, and built collector and viewer applications. Specify installed executable paths:

```powershell
python .\Test\Integration\Integration.py --java 'C:\Java\jdk\bin\java.exe' --openssl 'C:\OpenSSL\bin\openssl.exe'
```

The harness makes real Java, Schannel, and OpenSSL-based TLS 1.2/1.3 exchanges, records their bytes in a classic PCAP, replays them through the collector, checks database integrity and visible negotiated fields, and performs viewer read/render smoke checks. It writes `Build\Temp\Work\latest-integration.json`, including the generated journal and screenshot paths.

This verifies actual negotiation and the replay parser. Live Packet Monitor coverage is checked separately using traffic crossing the lab VM's network interface. The integration fixture contains six connections and is suitable for read/render smoke checks.

## Viewer and UI checks

A built viewer can read a journal without an interactive investigation session:

```powershell
.\Build\Temp\managed\bin\Cipherazzi.Viewer\release\Cipherazzi.Viewer.exe --verify .\capture.db
.\Build\Temp\managed\bin\Cipherazzi.Viewer\release\Cipherazzi.Viewer.exe --verify-ui .\capture.db .\Build\Temp\Work\viewer.png
```

`--verify` checks readable data and health. `--verify-ui` renders the viewer to the supplied image and exits. For reliable exit-status/output collection from the GUI executable in PowerShell, use `Start-Process -Wait -PassThru` and output redirection in automation.

The [UiTests project](UiTests/Cipherazzi.UiTests.csproj) runs observable desktop workflows and rendering checks. It requires an interactive Windows desktop. Set `$uiFixture` to a test journal with at least 250 rows visible under the default filter and observed certificate data for the general suite:

```powershell
$uiFixture = 'C:\CipherazziLab\capture.db'
dotnet run --project .\Test\UiTests\Cipherazzi.UiTests.csproj -c Release -- $uiFixture .\Build\Temp\Work\ui-checks
dotnet run --project .\Test\UiTests\Cipherazzi.UiTests.csproj -c Release -- --layout-audit $uiFixture .\Build\Temp\Work\layout-checks
dotnet run --project .\Test\UiTests\Cipherazzi.UiTests.csproj -c Release -- --scroll-audit $uiFixture .\Build\Temp\Work\scroll-checks
```

Use `--protocol-ui <db> <output>` with a mixed SSH/raw/WireGuard/IKEv2/OpenVPN fixture. Adding `--network` selects the expected DTLS 1.0/1.2 and TLS 1.3/QUIC path scenarios. Adding `--negotiation` expects the journal produced by replaying the capture that [NegotiationFixture.py](Integration/NegotiationFixture.py) writes: Kerberos change-password exchanges, a Kerberos reply beyond 64 KiB, the TDS encryption outcomes, and an SMB1 dialect selection, with the findings they raise. See [ProtocolUi.cs](UiTests/ProtocolUi.cs) for the required evidence; a standalone live DTLS journal needs the additional scenarios before this UI check can run. Migration and performance UI modes require the migration evidence scenarios expected by their harness. `--dpi-unaware` selects the 100% DPI test mode; also run with the normal DPI mode at the target desktop scale. Inspect screenshots for clipping, alignment, theme contrast, and native certificate actions.

The general SQLite suite verifies negotiation-history truncation updates and preserves the selected negotiation property during refresh. It also checks that unchanged inspector snapshots reuse their property descriptors. Protocol uses Alt+P and Partial exchanges uses Alt+X; the layout audit checks for duplicate access keys. Remote providers, certificate actions, and protocol rendering need their own relevant verification evidence.

## Database and relay checks

The [DatabaseLab project](DatabaseLab/DatabaseLab.csproj) exercises provider behavior, interrupted operations, policy/readiness evidence, and relay acknowledgement safety. Some modes expect specifically prepared data; inspect the selected harness's arguments and fixture before execution.

| Mode | Focus |
| --- | --- |
| Default replication run | SQL Server/PostgreSQL upload and metadata/certificate consistency. |
| `--retention` | Upload acknowledgement, failed remote commit, multiple destinations, local pruning, and preserved remote history. |
| `--sqlite-stress` | Cancellation of a long native SQLite aggregate. |
| `--stress`, `--advanced`, `--connectivity` | Connectivity, interrupted requests, and packaged application workflows. |
| `--pqc`, `--migration`, `--migration-remote` | Post-quantum classification, policies, baselines, and provider parity with their expected fixtures. |
| `--data-stress` | Adversarial data and bounded processing scenarios. |

The retention scenario needs a seed journal plus disposable SQL Server and PostgreSQL servers with connection strings in `CIPHERAZZI_SQLSERVER` and `CIPHERAZZI_POSTGRESQL`. Its accounts must be able to create and drop temporary databases. It also uses the native Release collector to execute cleanup. With those prerequisites prepared:

```powershell
$seedJournal = 'C:\CipherazziLab\capture.db'
dotnet run --project .\Test\DatabaseLab\DatabaseLab.csproj -c Release -- --retention $seedJournal .\Build\Temp\Work\retention-checks `
    .\Build\Temp\bin\Release\Cipherazzi.Collector.exe
dotnet run --project .\Test\DatabaseLab\DatabaseLab.csproj -c Release -- --sqlite-stress $seedJournal .\Build\Temp\Work\sqlite-checks
```

Remote checks can mutate databases and create artifacts containing connection strings. Restrict lab output access and use test credentials. Keep these checks separate from production replication and retention.

## Event publishing checks

The [Publishing project](Publishing/Publishing.csproj) runs actual publisher processes against collector replay output and local TCP/TLS receivers. It verifies server trust and hostname rejection, private CA and mutual TLS, Unicode framing and bounded metadata, event filters and background policy assessments, shared-revision pagination, interrupted delivery, durable cursors, source replacement, duplicate-instance exclusion, health throttling and warnings, and retention protection. Each run requires a new output directory:

```powershell
dotnet run --project .\Test\Publishing\Publishing.csproj -c Release -- `
    .\Build\Output\Cipherazzi.Publisher.exe .\Build\Output\Cipherazzi.Collector.exe .\Build\Temp\Work\publishing-checks
```

Appending `--windows-events` requires an elevated test process and also verifies source registration, independent Windows delivery while syslog fails, event IDs, and native message rendering. The harness registers a uniquely named temporary Application source and removes its registry key when finished. Test events remain in the Application log. It adds a temporary client certificate to the running account's personal certificate store for mutual TLS and removes it in cleanup; it does not add a trust root.

`results.json` records each check and process CPU, elapsed time, and sampled peak working set. The idle scenario runs for two seconds at the default poll interval. The `cpu_after_startup_ms` and `elapsed_after_startup_ms` fields exclude the first two seconds when a later sample is available; this short scenario verifies polling and shutdown, not sustained idle resource use. Other timed scenarios contain active journal updates, so their corresponding fields are not idle measurements. The first run of a self-contained executable can include runtime/native-library extraction. Record that separately when interpreting startup.

To test packaged executables in the prepared VM, first publish the test harness:

```powershell
dotnet publish .\Test\Publishing\Publishing.csproj -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -o .\Build\Temp\Work\publishing-check\test-tool
.\Test\Lab\Invoke-PublishingLab.ps1
```

Run the lab script from an elevated PowerShell host after `Build\Build.ps1 -Publish`. It copies the published collector, publisher, and test tool into a dedicated guest directory, runs the suite with Windows events, copies output back, and restores a VM it started to the off state. The collector only replays PCAP fixtures during these checks.

## Hyper-V lab

The [lab scripts](Lab/) require an elevated PowerShell host with Hyper-V, a Default Switch, PowerShell Direct access, and a dedicated Windows test VM. [New-Lab.ps1](Lab/New-Lab.ps1) accepts a Windows Enterprise ISO containing `install.wim` and creates a VM with a `Cipherazzi-Lab-*` name:

```powershell
.\Test\Lab\New-Lab.ps1 -IsoPath 'C:\Images\WindowsEnterprise.iso' -Name Cipherazzi-Lab-Tests
```

Lab state is stored in `Build\Temp\Work\hyperv\lab.json`; its credential file is protected for the creating Windows account. Prepare published applications with `Build\Build.ps1 -Publish`, run the TLS integration fixture, and stage the runtime payloads expected by each runner under `Build\Temp\Work\lab-payload`. The basic runner expects `java.zip`, `python.zip`, and `schannel\SchannelClient.exe`; OpenSSL suites need an `openssl` directory containing `openssl.exe` and its dependencies. Archive layouts must match the executable paths used in the scripts.

The runners assume a prepared lab. Some use host-specific Python paths and Default Switch address assumptions; inspect and adapt those to the lab host before running. Runners can start/reboot the VM, install/remove a service, and temporarily change firewall rules, routes, or offload settings. Use the dedicated VM and preserve output for cleanup verification.

| Runner | Focus |
| --- | --- |
| [Invoke-Lab.ps1](Lab/Invoke-Lab.ps1) | Basic live TLS, process ownership, viewer, and optional `-Telemetry` sources. |
| [Invoke-ServiceLab.ps1](Lab/Invoke-ServiceLab.ps1) | Service lifecycle and restart scenarios. |
| [Invoke-ProtocolLab.ps1](Lab/Invoke-ProtocolLab.ps1) | SSH and raw traffic, optionally with `-ClassifyRaw`. |
| [Invoke-PqcLab.ps1](Lab/Invoke-PqcLab.ps1) | PQC or advanced authentication/certificate/QUIC suites selected by `-Suite`. |
| [Invoke-NetworkLab.ps1](Lab/Invoke-NetworkLab.ps1) | Live DTLS 1.0/1.2 and IPv4 fragments. The extended network verifier also checks live DTLS 1.3 and IPv6 fragments. |
| [Invoke-PublishingLab.ps1](Lab/Invoke-PublishingLab.ps1) | Packaged syslog and Windows Event Log delivery, failure recovery, retention, and process resource measurements. |
| [Invoke-HttpSpyLab.ps1](Lab/Invoke-HttpSpyLab.ps1) | Live `--httpspy` proxy against a host-served HTTPS fixture: revocation, `Expect: 100-continue`, chunked trailers, redaction, refused certificates, pinning bypass, and process attribution. Accepts `-Payload` and `-LabRoot`. |
| [Invoke-LiveCaptureLab.ps1](Lab/Invoke-LiveCaptureLab.ps1) | Handshake latency and live collection under a chosen bulk rate. |
| [Invoke-CaptureCapacityLab.ps1](Lab/Invoke-CaptureCapacityLab.ps1) | Download, raw classification, duplex, and custom capacity profiles. |

Use [Get-LabState.ps1](Lab/Get-LabState.ps1) with `-Name Cipherazzi-Lab-Tests` (or the chosen VM name) to inspect the lab and [Stop-Lab.ps1](Lab/Stop-Lab.ps1) to shut it down when finished. Check each runner's recorded results, collector health, endpoint results, and cleanup outcome.

## Performance

The [PerformanceAudit project](PerformanceAudit/PerformanceAudit.csproj) measures full database workflows, including first-call and repeated elapsed time, CPU, allocation, and working set:

```powershell
dotnet run --project .\Test\PerformanceAudit\PerformanceAudit.csproj -c Release -- .\capture.db .\Build\Temp\Work\performance.json --features
dotnet run --project .\Test\PerformanceAudit\PerformanceAudit.csproj -c Release -- --query-costs .\capture.db .\Build\Temp\Work\query-costs.json
```

`--features` includes readiness, policy, and certificate inventory reads. The first-call measurement is not a full cold application startup measurement: measure process launch and the first usable view separately. Remote reads accept `sqlserver` or `postgresql` as the first argument and use `CIPHERAZZI_CONNECTION`.

[NativeAudit.ps1](PerformanceAudit/NativeAudit.ps1) compares collector replay against local and workspace storage with the same input. The live and capacity VM runners measure interface capture under concurrent handshake and bulk workloads. Capacity profiles use `label`, `rate` in MiB/s, `direction` (`download`, `upload`, or `both`), `handshakes` per second, `raw`, and `baseline` fields; supply a JSON profile array through `-Profiles` to represent the deployment workload.

Measure idle/startup, ordinary workstation activity, busy server/storage activity, and sustained bursts. Compare collection enabled and disabled on the same environment. Record OS image, CPU, memory, interface/offload state, storage, throughput, handshake rate, collector options, viewer scope, and capture/queue losses. CPU percentages should specify whether they are relative to one logical core or the whole machine.

Separate realistic enterprise workloads from stress cases beyond the supported profile. A low CPU result with dropped packets is not full coverage, and replay speed alone is not a live capture capacity guarantee. See [deployment resource planning](../docs/Deployment.md#resource-planning-and-operations) and [coverage limits](../docs/Coverage.md#capacity-and-confidence).

## Detection matrix interpretation

The separate `Cipherazzi-Test` repository contains the reference traffic and detection matrix scripts, including `Run-All-Tests.ps1`, `Verify-Detection.py`, and `Run-Reference-Matrix.py`. When using it alongside this checkout, point verification at the collector journal produced by that run. Its generated `CIPHERAZZI_DETECTION_REPORT.md` files are evidence for their original runs and should be preserved.

Count detected probes and verified fields separately. A test can create a successful endpoint exchange while passive capture still lacks encrypted authentication, loopback visibility, or endpoint completion evidence. For extended live coverage, use `--extended --directory <run>`. Supply the capture journal for DTLS 1.3 and the IPv4 and IPv6 fragment probes, plus the DTLS 1.3 client's output. The IPv6 probe carries a fragmented DTLS 1.2 ClientHello. The DTLS 1.3 check combines visible hello evidence with a completion report. Record unavailable fields, failed probes, and capture losses alongside passing observations. [Verify-Network.py](Lab/Verify-Network.py).

QUIC path fixtures check whether the Collector associates paths by their visible connection ID.
