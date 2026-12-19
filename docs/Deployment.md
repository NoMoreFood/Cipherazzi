# Deployment and operations

## Choose an installation

| What you want to do | What to install |
| --- | --- |
| Capture and investigate on the same computer | Keep **Collector** and **Viewer** selected in the MSI. |
| Capture continuously on a server or managed PC | Install **Collector**. Add the optional relay or publisher if you need a shared database or event feed. |
| Investigate captures made elsewhere | Install **Viewer** to open an existing journal or a shared database. |
| Capture for one session or replay a packet capture | Use **Launch collector…** in the Viewer with the Collector available and the service stopped. |

The x64 MSI requires Windows 10 version 1607, Windows Server 2016, or later. Use a Windows edition supported by the bundled .NET runtime for the Viewer, Relay, and Publisher. [Microsoft's supported Windows versions](https://learn.microsoft.com/en-us/dotnet/core/install/windows#supported-versions).

Network-interface capture requires Windows Packet Monitor streaming. Where it is unavailable, the default capture still includes same-host traffic, local process ownership, and any enabled endpoint sources. Network-only capture and explicitly selected network components require Packet Monitor streaming. Verify the capture source in **Capture health** on each Windows image you plan to deploy. [Windows Packet Monitor streaming](https://learn.microsoft.com/en-us/windows/win32/pktmon/packetmonitor/nf-packetmonitor-packetmonitorcreaterealtimestream).

### MSI

Open `Cipherazzi-win-x64.msi`, choose the features you need, and finish setup with administrator approval. If you select **Collector**, its service starts automatically. With **Viewer** installed, open **Cipherazzi Viewer** from the Start menu and use **Connect** to browse to the default journal at `C:\ProgramData\Cipherazzi\capture.db`. [Get the installer from GitHub Releases](https://github.com/NoMoreFood/Cipherazzi/releases).

By default, **Help** and F1 open the [Cipherazzi wiki](https://github.com/NoMoreFood/Cipherazzi/wiki). To use the guide offline, select **Offline Help (PDF)** under **Viewer**. Setup installs `Cipherazzi.Help.pdf` beside the Viewer. You can add or remove this option later by running setup and choosing **Change**.

For unattended installation, run one of these commands from an elevated PowerShell window in the directory containing the MSI. The first installs both Collector and Viewer.

```powershell
msiexec.exe /i .\Cipherazzi-win-x64.msi /qn /norestart
msiexec.exe /i .\Cipherazzi-win-x64.msi ADDLOCAL=Collector /qn /norestart
msiexec.exe /i .\Cipherazzi-win-x64.msi ADDLOCAL=Viewer /qn /norestart
msiexec.exe /i .\Cipherazzi-win-x64.msi ADDLOCAL=Viewer,OfflineHelp /qn /norestart
```

The default application directory is `%ProgramFiles%\Cipherazzi`. The Collector runs as LocalSystem under the service name `Cipherazzi`, writes its log to `%ProgramData%\Cipherazzi\service.log`, and registers the `Cipherazzi` source in the Windows Application log. In Windows **Services**, start or stop **Cipherazzi Network Cryptography Monitor** as needed.

Pass continuous capture settings in `COLLECTOROPTIONS` to enable optional sources or adjust retention. [Collector options](#collector-options).

Prepare the Relay and Publisher configuration files before selecting their optional features. Pass absolute paths in `RELAYCONFIG` and `PUBLISHERCONFIG`.

```powershell
msiexec.exe /i .\Cipherazzi-win-x64.msi ADDLOCAL=Collector,Viewer `
    'COLLECTOROPTIONS=--replication-required --retention-mb 2048' /qn /norestart
msiexec.exe /i .\Cipherazzi-win-x64.msi ADDLOCAL=Collector,Viewer,Relay,Publisher `
    'RELAYCONFIG=C:\CipherazziConfig\relay.json' 'PUBLISHERCONFIG=C:\CipherazziConfig\publisher.json' /qn /norestart
```

Start from the example configurations and set `source` to the local journal path, such as `C:\ProgramData\Cipherazzi\capture.db`. Relative paths resolve beside the configuration file. Both services run as LocalSystem by default, need access to their configuration and journal, and write operational logs under `%ProgramData%\Cipherazzi`. Provision any protected credentials for the account that will use them. [Relay example](../Source/Deployment/Relay.example.json), [Publisher example](../Source/Deployment/Publisher.example.json).

If the journal directory already exists, setup requires Administrators or SYSTEM ownership of it and its immediate children. Setup rejects reparse points in those locations.

If you installed the standalone Collector service, remove it with `--uninstall` before installing the MSI Collector feature. To remove an MSI installation, use Windows **Installed apps** or rerun the MSI and choose **Remove**. Uninstalling preserves journals and logs.

### Standalone service

From an elevated console in a published application directory:

```powershell
.\Cipherazzi.Collector.exe --install
sc.exe query Cipherazzi
sc.exe stop Cipherazzi
sc.exe start Cipherazzi
```

`--install` copies the collector into System32, registers automatic startup under LocalSystem, and starts the service. Supplied capture options persist in its service command line. The default journal and log paths match the MSI installation. `--db <file>` persists an absolute custom journal path; prepare that directory and its permissions first.

Changing the standalone service's binary or capture options requires `--uninstall` followed by installation with the desired arguments. Run uninstallation from the matching collector binary in an elevated console:

```powershell
.\Cipherazzi.Collector.exe --uninstall
```

Journals and logs remain available after uninstallation. A collector executable still in use can be scheduled for removal at reboot.

## Interactive collection and replay

Use **Launch collector…** in the Viewer when you want to collect for one session or open a saved `.pcap` or `.pcapng` capture. Choose where to save the new journal and the Viewer opens it when collection starts. [Start or replay a capture in the Viewer](Viewer.md#start-or-replay-a-capture).

For a one-minute capture from PowerShell, open an elevated console in the published application directory.

```powershell
New-Item -ItemType Directory -Path .\captures -Force | Out-Null
.\Cipherazzi.Collector.exe --db .\captures\short.db --duration 60
```

Leave out `--duration` to collect until you press Ctrl+C. Use `--list-sources` to see available capture sources. The interactive default journal is `cipherazzi.db` in the current directory. Open the journal in the Viewer while the Collector runs or after it exits.

To replay a saved capture, choose an existing packet capture and a new journal in a writable folder. Use `--no-process` because the file omits historical process ownership.

```powershell
.\Cipherazzi.Collector.exe --db .\replay.db --replay .\capture.pcap --no-process
```

Replay accepts classic PCAP and PCAPNG directly with Ethernet, raw IP, raw IPv4, or raw IPv6 records. Classic PCAP supports microsecond and nanosecond timestamps. PCAPNG supports multiple sections and interfaces and uses each interface's timestamp resolution and offset. Simple Packet Blocks have no timestamp.

## Collector options

| Option | Behavior / default |
| --- | --- |
| `--config <file>` | Load one JSON object of command options; relative paths resolve beside the file. Command-line values after `--config` override scalar values from the file. Restart a service to reload it. |
| `--db <file>` | SQLite journal; interactive default `cipherazzi.db`, service default `%ProgramData%\Cipherazzi\capture.db`. |
| `--duration <seconds>` | Stop an interactive capture after a positive duration; omitted means continuous. |
| `--source <id>` | Select a Packet Monitor component from `--list-sources`; repeat to select several. Default sources are network interfaces. |
| `--loopback-only` | Capture same-host TCP/UDP with the packaged signed driver and no Packet Monitor sources; cannot be combined with `--source`. |
| `--no-loopback` | Capture network sources without the loopback driver. By default both are captured. |
| `--max-flows <n>` | Maximum tracked TCP/UDP flows; default 32,768, range 1–1,000,000. |
| `--buffer-mb <n>` | Protocol inspection/reassembly budget; default 128 MiB, range 1–4096 MiB. |
| `--retention-days <n>` | Age cleanup; default 30 days, range 0–36,500. Zero disables age cleanup. |
| `--retention-mb <n>` | Live journal page target; default 512 MiB, range 0–1,048,576 MiB. Zero disables size cleanup. |
| `--replication-required` | Protect records until upload acknowledgement, including before the first relay destination registers. |
| `--no-process` | Disable local process attribution. |
| `--no-http` | Disable general HTTP metadata monitoring while retaining authentication and tunnel evidence. |
| `--classify-raw` | Enable optional high-entropy sampling of otherwise unidentified TCP/UDP traffic. |
| `--schannel` | Subscribe to emitted Schannel and CAPI2 events. |
| `--jfr-directory <dir>` | Watch an existing directory of atomic Java Flight Recorder JSON exports. |
| `--endpoint-directory <dir>` | Watch an existing directory of atomic TLS/raw endpoint reports. |
| `--endpoint-only` | Collect configured endpoint sources without packets. Requires Schannel, a JFR directory, or an endpoint directory. |
| `--import-jfr <file>` | Import a JFR JSON export without packet capture. |
| `--replay <file>` | Read packets from a classic PCAP or PCAPNG file. |
| `--list-sources` | List the loopback source and available Packet Monitor components. |
| `--install` / `--uninstall` | Install or remove the standalone service. |
| `--help` / `-h` | Print usage and capture limitations. |

Service installation supports continuous live capture options; replay, duration, source listing, and one-off JFR import cannot be service installation modes. See [endpoint telemetry](EndpointTelemetry.md) before enabling optional sources.

## HTTP Spy

Use HTTP Spy when you need request and response contents to troubleshoot an application. In **Launch collector…**, select **Decode web traffic (HTTP Spy)** and choose a journal. A **Key log** from a compatible application allows passive decoding. For live capture, **Launch target app with key log…** can start the application with the correct environment. Leaving **Key log** empty for live capture uses a local interception proxy with a temporary trusted root certificate. [View and export decoded messages](Viewer.md#export-and-decoded-messages).

To limit live interception to a particular host or process, start the Collector from an elevated console.

```powershell
.\Cipherazzi.Collector.exe --db .\captures\capture.db --httpspy `
    --httpspy-host '*.example.com' --httpspy-process browser.exe --httpspy-port 443,8443
```

Without a key log, live HTTP Spy intercepts outbound IPv4 and IPv6 TCP connections on the selected ports, defaulting to 443. Host and process filters restrict interception; both must match when both are supplied. Unmatched traffic retains its original TLS connection. The proxy validates the real server's certificate, terminates TLS 1.2 with the client, and relays HTTP/1.1. Certificate pinning and client certificates can prevent interception; affected server addresses may temporarily bypass inspection after a failed connection. QUIC and HTTP/3 are not decoded.

For applications that export TLS secrets, use passive capture with a key log instead:

```powershell
.\Cipherazzi.Collector.exe --db .\captures\capture.db --httpspy --keylog .\captures\secrets.log
.\Cipherazzi.Collector.exe --db .\captures\replay.db --replay .\capture.pcap `
    --no-process --httpspy --keylog .\captures\secrets.log
```

Set `SSLKEYLOGFILE` in the target application's environment before launching it, pointing to the same absolute key-log path. Live capture tails the file and allows the application to create it after collection starts. Replay reads an existing file. With the corresponding secrets, HTTP Spy decodes HTTP/1.x and HTTP/2 over TLS 1.2/1.3, and HTTP/3 over QUIC v1/v2, including server push. To inspect 0-RTT requests, the key log must contain `CLIENT_EARLY_TRAFFIC_SECRET` and the capture must show the server accepting early data. This mode preserves certificate trust, pinning, and mutual TLS. Schannel applications do not provide secrets through `SSLKEYLOGFILE`. Replay without a key log decodes cleartext HTTP only.

| Option | Behavior / default |
| --- | --- |
| `--httpspy` | Enable decoded HTTP storage beside the journal. |
| `--keylog <file>` | Use exported TLS secrets for passive capture or replay. |
| `--httpspy-host <pattern>` | Match SNI or IP with case-insensitive `*` and `?` wildcards; repeat for alternatives. |
| `--httpspy-process <name/pid>` | Match process name, wildcard, or PID; repeat for alternatives. |
| `--httpspy-port <ports>` | Comma-separated TCP ports, default 443. |
| `--httpspy-body-kb <n>` | Retain up to 64 KiB per body by default; range 0–16,384. Zero keeps headers only. |
| `--httpspy-credentials` | Retain credential-bearing header values, which are masked by default. |
| `--httpspy-retention-days <n>` | Default seven days; range 0–36,500. Zero disables age cleanup. |
| `--httpspy-retention-mb <n>` | Default 1024 MiB live-page target; range 0–1,048,576. Zero disables size cleanup. |

Keep the journal and its matching `HttpSpy` file together when moving a capture. The Collector and Viewer check the journal identity before opening recorded messages. For older stores, every recorded run must still exist in the journal. If verification fails, restore the matching pair or use a new journal path. Replaying an old capture starts the age limit at import time. The size limit still applies.

These options require `--httpspy`. Host, process, and port filters apply only to live interception without a key log. HTTP Spy cannot run in endpoint-only mode. See [security and data access](#security-and-data-access) for store permissions, sensitive data, and temporary certificate cleanup.

## Automatic local retention

The Collector cleans up old data automatically. The default age limit is 30 days and the default size target is 512 MiB of live journal pages. Cleanup can remove eligible connection metadata, endpoint events, certificate links, and unreferenced certificates. Connections must have ended or belong to a stopped capture session. Age cleanup uses activity timestamps, allows a five-minute quiet period, and waits for the capture session to age out. Under size pressure, the oldest eligible records go first, including records younger than the age limit.

Retention protects active connections and records awaiting acknowledgement from any registered relay or event publishing destination. If machines will start capturing before the destination is ready, use `--replication-required` to also protect records before the first destination registers.

For example, a standalone service configured for upload protection and a larger local journal target can be installed with:

```powershell
.\Cipherazzi.Collector.exe --install --replication-required --retention-days 30 --retention-mb 2048
```

The size target counts live SQLite pages. Allocated database space and the write-ahead log can exceed it; reclamation is incremental and readers can delay it. Active data, a protected upload backlog, and the quiet period can also keep live pages above the target. This is a cleanup target rather than a disk quota.

Use **Capture health** on a local journal to inspect live page size, pruned counts, and blocked cleanup. Investigate unavailable relay or event publishing destinations and provide disk capacity when uploads are protected. Destination registration remains relevant after the sending process stops. The event publisher supports `--unregister` for retiring its own destinations; the database relay has no destination-unregistration command. Removing acknowledgement records manually can permit data loss.

Setting both retention values to zero disables automatic pruning. This also requires an independent storage plan. Local cleanup does not propagate deletes to remote databases: configure central retention and backups separately.

## Central metadata replication

Use the Relay to review metadata from several computers in a shared SQL Server or PostgreSQL database. Create the destination database and give the Relay account permission to initialize its `cipherazzi` schema, tables, and indexes. Use a separate read account for the Viewer.

Provision an account-protected connection file with the relay. The command prompts for a connection string without echoing it. Use certificate-validated encrypted database connections; SQL Server also supports integrated authentication.

```powershell
.\Cipherazzi.Relay.exe --protect-connection C:\CipherazziConfig\relay.credential --provider sqlserver
.\Cipherazzi.Relay.exe --source "$env:ProgramData\Cipherazzi\capture.db" --provider sqlserver `
    --connection-file C:\CipherazziConfig\relay.credential
```

For PostgreSQL, use `--provider postgresql` for both commands. Add `--local-system` to the provisioning command from an elevated console when preparing credentials for the default MSI relay service. For another service account, provision while running as that account. A connection file is usable only by its owning account; do not put connection strings in service arguments or configuration JSON.

The relay requires write access to the local journal to register and advance durable acknowledgements. Its remote cursor advances in the same transaction as the uploaded rows; the local acknowledgement advances after remote commit. Interrupted uploads resume using these cursors. `--once` catches up and exits; without it the relay runs until Ctrl+C and retries interrupted connections.

The MSI Relay feature installs and starts `CipherazziRelay` using the file supplied in `RELAYCONFIG`. Set `source`, `provider`, and `connection-file` in that JSON file. For interactive operation, use the command above or `--config <file>`.

Provision a separate read connection for the viewer account and open it with:

```powershell
.\Cipherazzi.Viewer.exe --connection-file C:\CipherazziConfig\viewer.credential
```

The viewer's **Connect** dialog also supports local SQLite, SQL Server, and PostgreSQL. It does not store database passwords in `Viewer.config`. Require encrypted connections with certificate verification for central metadata; the dialog's certificate-trust override relaxes that verification.

## Event publishing

Use [event publishing](Publishing.md) to send selected connection, endpoint, and capture health metadata to a TLS syslog receiver or the Windows Application log. Publishing runs separately from collection, requires journal write access for its cursors, and remains disabled until configured and started. The MSI Collector feature registers the Windows event source; the optional Publisher feature starts `CipherazziPublisher` using the file supplied in `PUBLISHERCONFIG`. Include publisher output, delivery recovery, receiver capacity, and protected backlog storage in deployment planning.

## Resource planning and operations

Pilot representative workstations and busy servers with their normal network interfaces, offloads, storage, antivirus, and endpoint sources. Measure idle collection, startup, normal work, sustained bulk transfers, concurrent handshakes, and interrupted central connectivity. Use [the performance harnesses](../Test/README.md#performance) to make repeatable comparisons.

The 128 MiB setting bounds protocol inspection storage, not the entire process working set or Windows capture buffers. Increasing flow or buffer limits trades memory for coverage under load. Increasing the buffer does not increase the Packet Monitor streaming packet-size limit or prevent operating-system capture loss. Raw classification and optional endpoint sources add work; enable them according to the information required.

For local SQLite capture journals, use a local disk with appropriate permissions and capacity. Use the relay for centralization. Back up a running SQLite journal through a SQLite-aware backup mechanism, or stop its writer cleanly before copying; committed state may still depend on the `-wal` file.

Monitor **Capture health** for capture, packet queue, database queue, process, and telemetry losses; truncated or malformed packets; flow and reassembly limits; and a recent session heartbeat. Counters that increase during a workload indicate incomplete evidence. The session heartbeat and its counters are written with each batch of observations and every five seconds while nothing new is recorded; the viewer reports no recent heartbeat after ten seconds. A quiet display can also result from the wrong capture source, loopback traffic, or an unavailable endpoint source. Consult `service.log` for service startup or capture failures.

There is no universal CPU, memory, storage, or loss-free throughput guarantee. Practical limits depend on the target operating system, interface behavior, concurrent flows, handshake rate, and storage latency. Treat unusually extreme workloads outside the intended deployment profile as documented capacity limits, and retain the measured limits for each supported enterprise profile.

## Security and data access

By default, the collector persists protocol metadata, identities, endpoint report provenance, sample statistics, and public certificate DER. Application payload samples and reassembly bytes remain transient in this mode.

[HTTP Spy](#http-spy) is optional and retains decoded headers and bounded bodies. Live interception temporarily installs a certificate authority in the machine Trusted Root store. Passive key-log capture does not install one. Protect supplied key logs as secret material.

Decoded messages are stored separately in `HttpSpy` beside the journal, with the journal's filename. The defaults retain up to 64 KiB of each body and limit this store to seven days and 1 GiB. The elevated collector restricts this directory to SYSTEM and Administrators. Credential-bearing headers are masked unless credential capture is enabled, but URLs and bodies can still contain passwords, tokens, personal data, and other sensitive content. Apply appropriate access and retention controls to the store, HAR exports, saved bodies, and backups. Supplied key-log files are not removed by the collector's retention policy.

The live proxy creates local signing keys for its temporary authority and certificates. A clean shutdown removes its certificates and key containers; a later HTTP Spy startup removes abandoned authorities after a crash. Check the machine's Trusted Root store if an interrupted run will not be followed by another HTTP Spy session.

The default service journal directory grants SYSTEM and Administrators full access and local Users read/execute access. Metadata can include hostnames, addresses, process paths, accounts, and certificate subjects. Tighten read access if that inventory is sensitive. Custom journal and report directories need explicit permissions appropriate to their writers and readers.

Treat endpoint report writers as trusted sources: anyone able to write reports can influence recorded completion, algorithm, certificate, or verification evidence. Keep report directories writable only by the intended reporters and administrators. See [report contracts and provenance](EndpointTelemetry.md#application-reports).

Local viewing is read-only, and native certificate opening checks the stored DER against its recorded SHA-256 fingerprint. These measures do not authenticate the journal as a whole. Protect the collector binary, journal writers, relay credentials, central database, and backups through the enterprise's ordinary access controls.
