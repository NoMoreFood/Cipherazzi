# Using the Viewer

## Connect and investigate

1. Choose **Connect** (Ctrl+O). For a capture journal on your computer, select **SQLite** and browse to its `.db` file. The default Collector service journal is `C:\ProgramData\Cipherazzi\capture.db`. The Viewer opens the journal read-only, even while capture is running. For shared captures, choose **SQL Server** or **PostgreSQL** and enter the connection details or use **Load connection…** for an account-protected connection file.
2. In **Connections**, use **Search** to find a server name, address, process, cipher, or group. Choose a **Protocol** to narrow the list. Use **Partial exchanges** to see only incomplete exchanges.
3. Select a row and expand the sections in the details pane to see the negotiation stages, algorithms, process ownership, certificates, and findings. Select a property to read its description, or right-click for copy and expand or collapse actions.

For TLS connections, the source is the client and the destination is the server. Either can be local. Process ownership is available for the local endpoint when the Collector can identify it. [Process ownership and capture sources](Coverage.md#process-ownership-and-capture-sources).

Use **Filters…** to set a UTC date range, add field conditions, or save a search. Connections and endpoint telemetry have separate filter scopes. Press Ctrl+F to focus **Search** and Escape in that field to clear the query while keeping other filters.

The newest observations appear first, with 250 rows per page by default. Use **Older** and **Newer** to move between pages. **Live** follows new observations and pauses on older connection pages. Use **Refresh** (F5) for a manual update.

Choose **Help** or press F1 to look up cryptographic settings, status messages, and abbreviations in the [Cipherazzi wiki](https://github.com/NoMoreFood/Cipherazzi/wiki). If you installed [Offline Help (PDF)](Deployment.md#msi), the Viewer opens the local guide in your default PDF reader.

## Start or replay a capture

With the Collector installed or available beside the Viewer, choose **Launch collector…** when no collector is running. If you installed the Collector service, use Windows **Services** to stop **Cipherazzi Network Cryptography Monitor** before starting a separate capture.

1. Select **Live capture** to record traffic from this computer, or **Replay a capture file** and choose a `.pcap` or `.pcapng` file.
2. Choose the **Journal** where the Collector will save its observations. Use a new journal when you want to review a replay or a one-off capture on its own.
3. Choose **Start collector**. Approve any administrator prompt for live capture. The Viewer opens the journal once the Collector creates it.

The Collector runs in its own console and keeps running after you close the Viewer. Press Ctrl+C in the Collector console to finish saving observations and stop. If you paused the Collector service, start it again in Windows **Services**. [Capture options and command-line examples](Deployment.md#interactive-collection-and-replay).

## Check a quiet or incomplete capture

- Check that you opened the intended journal. Clear **Search** and any filters, return to the newest page, and use **Refresh**.
- Start a fresh connection after capture begins. If the exchange is still missing, use **Capture health** to check the recent heartbeat, capture source, packet losses, and inspection limits. For a shared database, use **PQC readiness** → **Capture coverage** to review capture health by computer.
- For traffic within the same computer, check that the live capture includes same-host traffic. For encrypted fields such as TLS 1.3 handshake signatures, look for a report in **Endpoint telemetry**. [Capture coverage and limitations](Coverage.md).

## Views

| To answer this question | Open |
| --- | --- |
| What did this connection negotiate? | **Connections** |
| Which protocols and algorithms are common in this capture? | **Visualizations** for charts or **Analytics** for grouped results and trends. |
| What did the application or operating system report? | **Endpoint telemetry** |
| Where do we see post-quantum key establishment or authentication? | **PQC readiness** |
| Where did a public certificate appear? | **Certificates** |
| Which observations violate a policy or need more evidence? | **Policies** |
| What did a recorded web request or response contain? | **HTTP Spy** with decoded capture enabled. |

## Open and export certificates

In **Connections**, use the open icon at the right of a certificate heading such as **Server 1 certificate** to open that certificate in the Windows certificate viewer. The action is available even when the section is collapsed if a single stored certificate is linked to it.

In **Certificates**, double-click a row or choose **Windows certificate viewer…**. Use **Export certificate…** to save the public certificate as DER or PEM. **Observed usage** shows the computers, applications, and evidence sources where the certificate appeared. An endpoint report matched to a negotiation counts with that negotiation. Position 1 is the leaf when a chain position is available. Reports that identify only an application leave its client or server role unknown.

Opening and exporting require stored certificate bytes whose SHA-256 fingerprint matches the recorded fingerprint. Windows evaluates trust using the viewing computer's settings. For the original connection's trust decision, check the reported peer verification in **Endpoint telemetry**. [What certificate evidence can tell you](Coverage.md#interpret-a-connection).

## Export and decoded messages

In **Connections**, **Endpoint telemetry**, or **Policies**, choose **Bulk export…** to save all matching results in CSV or JSONL, including results on other pages. Policy exports use the active policies and filters. Choose **Cancel bulk export** to stop an export and keep the destination file as it was. **Analytics** has its own export for the displayed results.

To read decoded requests and responses, open the local journal used with HTTP Spy. Run the Viewer as administrator if the Collector created an administrator-only store. In **HTTP Spy**, search for a message and select it to view its headers, timing, and available body. You can save a body or preview a supported image. **Export HAR…** saves all matching messages with retained bodies. Protect HAR files and saved bodies as you would the original traffic. [HTTP Spy setup and retention](Deployment.md#http-spy).

## Post-quantum readiness and baselines

Open **PQC readiness** and choose a **Time range** and **Group by**. Inspect **Key establishment**, **Handshake authentication**, and **Endpoint completion** individually. A hybrid key exchange can still use classical authentication. The readiness percentages include observations with unknown evidence. Use **Capture coverage** to check for differences in collection before comparing results across computers.

Before a migration change, choose **Capture baseline…** to save the results as JSON. After collecting representative traffic again, choose **Load baseline…** to compare it with the current results. Use comparable filters and time ranges, and set **Min. samples** to the minimum observations you want to compare in each group. Review the evidence and capture coverage behind any change.

## Policies and findings

In **Policies**, select an existing policy or choose **Add policy**. Set the protocol and requirements. To target an application or server, use a computer, process name or path, or server name with case-insensitive wildcards such as `*.example.com`. Specify whether the process scope applies to the client, server, or either endpoint. Choose **Apply policies** to evaluate captures against all enabled rules that match each observation.

The default **PQC migration** policy requires TLS 1.2 or later, post-quantum key establishment with standardized groups, and reported endpoint completion. Add client or server authentication requirements if your migration calls for them. Other TLS requirements include approved group and signature IDs, certificate roles and algorithm OIDs, and reported peer verification. Use decimal or `0x` hexadecimal algorithm IDs and numeric certificate OIDs. TLS policies cover DTLS and QUIC TLS evidence. SSH, SMB, WireGuard, IKEv2, OpenVPN, and LDAP have their own requirements.

Check **Policy results** for counts and **Evidence examples** for the underlying observations. **Violation** identifies an observed policy failure. **Insufficient evidence** identifies a requirement that needs more information, such as a missing completion report. Use **Export configuration…** to share the rules or evaluate them through the publisher. [Publish policy results](Publishing.md#select-events-and-resource-limits).

**Connections** also flags observed issues such as legacy algorithms, unsigned LDAP, unencrypted logins, and login-only TDS protection. Its general TLS findings default to TLS 1.2 or later, finite-field DH of at least 2048 bits, and a warning when extended master secret is missing where applicable. Adjust these thresholds in the viewer configuration.

## Settings

Use **Options** to set the theme, live refresh interval, page size, analytics, and visible columns. Connection and investigation grids also offer column settings from their header menus. The Viewer saves your preferences in `%LOCALAPPDATA%\Cipherazzi\Viewer.config`. Use **Save connection…** in the **Connect** dialog to save server credentials in an encrypted file for your Windows account.

### Shared configuration

The Viewer normally loads built-in defaults, the configuration beside the executable, and your per-user preferences, in that order. If a configuration file is invalid, the Viewer shows a warning and keeps the settings it already loaded.

For a repeatable team setup, specify a configuration file to apply on top of the built-in defaults. **Options** saves to your per-user file. Edit the shared file itself to change settings for launches that use it.

```powershell
.\Cipherazzi.Viewer.exe .\capture.db --config .\team-viewer.config
```

Configuration files are limited to 256 KiB. Larger page sizes, wider time ranges, and faster polling increase the work involved in each investigation. Use the shipped file for column and policy examples. [Viewer configuration](../Source/Viewer/Cipherazzi.Viewer.config).

| Setting | Default | Accepted values |
| --- | --- | --- |
| `theme` | `System` | `System`, `Light`, `Dark` |
| `live` | `true` | `true`, `false` |
| `showHttp` | `true` | `true` or `false` to include or hide ordinary HTTP metadata |
| `showLoopback` | `true` | `true` or `false` to include or hide same-host observations |
| `pollMilliseconds` | 250 | 100–10,000 |
| `pageSize` | 250 | 50–2000 |
| `analyticsMinutes` | 1440 | 0–525,600, with zero for all time |
| `analyticsRefreshSeconds` | 5 | 2–300 |
| `topGroups` | 20 | 5–100 |
| `baselineMinimumSamples` | 5 | 1–1,000,000 |
| `findings minimumTls` | 771 | 768–772, corresponding to SSL 3.0 through TLS 1.3 |
| `findings minimumDhBits` | 2048 | 512–16,384 |
| `findings warnMissingEms` | `true` | `true`, `false` |
