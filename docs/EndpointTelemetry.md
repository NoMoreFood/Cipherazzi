# Endpoint telemetry

Use endpoint telemetry to see what an application or Windows reported about a connection. Depending on the source, a report can provide the TLS 1.3 handshake signature, handshake completion result, or the application's peer verification decision.

## Windows events

For applications that use Windows TLS, select **Collect Schannel events** in the Viewer's **Launch collector…** dialog or add `--schannel` when starting the Collector.

```powershell
.\Cipherazzi.Collector.exe --db .\capture.db --schannel
```

This subscribes to Windows Schannel and CAPI2 events. If events are missing, check that the application uses those providers and that Windows is configured to emit the relevant events.

## Java Flight Recorder

If you already have a Java Flight Recorder (JFR) JSON export, import it into a journal.

```powershell
.\Cipherazzi.Collector.exe --db .\java-import.db --import-jfr .\events.json
```

For ongoing collection, point the Collector at the directory where your JVM event exports are saved.

```powershell
$javaReports = Join-Path $env:LOCALAPPDATA 'Cipherazzi\JavaReports'
New-Item -ItemType Directory -Path $javaReports -Force | Out-Null
.\Cipherazzi.Collector.exe --db .\capture.db --jfr-directory $javaReports
```

The report fields depend on what the JVM emits. For example, a Java recording may have a TLS handshake event without the TLS 1.3 handshake signature scheme.

## Application reports

If your application or a trusted adapter exports Cipherazzi reports, configure the Collector to watch the export directory. Create it first and grant write access only to the intended reporters and administrators.

```powershell
.\Cipherazzi.Collector.exe --db .\capture.db --endpoint-directory .\endpoint-reports
```

### Report format

When integrating an application, write each complete report to a temporary file and rename it atomically to a `.json` file in the watched directory. The schemas define field names and bounds.

| Contract | Use |
| --- | --- |
| [EndpointReport.schema.json](../Source/Collector/EndpointReport.schema.json) | `cipherazzi.endpoint/1`: TLS, QUIC, or DTLS handshake and established-connection evidence. |
| [RawEndpointReport.schema.json](../Source/Collector/RawEndpointReport.schema.json) | `cipherazzi.raw/1`: reported raw TCP/UDP encryption evidence. |

The published distribution and the MSI Collector feature include both schemas.

Both contracts identify the provider, PID, process start time, report time, endpoint role, transport, and success. Timestamps use Unix-epoch microseconds. Process lifetime, socket identity, and operation timing help distinguish reused PIDs and sockets. Keep host clocks and reporter timestamps consistent.

TLS handshake reports require `handshake_started_us`. An established-connection observation uses `observation: "connection"`, requires success, and omits handshake timing. Socket endpoints may be omitted when unavailable; those reports remain unassociated with packets. `process_scope: "application"` records the reporting application without claiming it owns the TLS socket. Unknown roles and transports remain unknown.

Successful TLS reports require a cipher ID and a wire version, except that QUIC may omit an unspecified TLS version. Successful DTLS reports use `0xfeff`, `0xfefd`, or `0xfefc` as the wire version, encoded as a JSON integer. Optional fields include the selected group, peer and local handshake signature schemes, selected ALPN, peer verification, and public server/client certificate chains as base64 DER. QUIC packet association also needs the original destination connection ID; reports without it remain unassociated.

Raw reports require both socket endpoints, `operation_started_us`, the algorithm, mode, and key size in bits. These are reported application properties; the entropy classifier cannot infer them. Use only public metadata in either contract: report no application plaintext, private keys, traffic secrets, or session key material.

Anyone who can write a valid report can influence the recorded evidence. Manage old report files through the application's storage policy. Journal retention applies to the stored observations.

## Review endpoint evidence

Open **Endpoint telemetry** in the Viewer and select an event to see its provider, result, available fields, and match to a packet observation. A report can remain unmatched when the packet exchange is missing or ambiguous. Read the reported completion, peer verification, and packet match as separate pieces of evidence.

If you expected reports and see none, check **Capture health** for source errors and confirm that the provider emitted events or the export directory contains complete reports.

To send endpoint results to syslog or the Windows Application log, select the `endpoints` event kind in the optional Publisher. It sends a subset of the recorded metadata. [Event publishing](Publishing.md).
