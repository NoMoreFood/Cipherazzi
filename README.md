# Cipherazzi

Cipherazzi helps you investigate how applications and servers use network encryption on Windows. See which TLS versions and algorithms connections negotiate, which local processes are involved, and which public certificates appear. Use the desktop Viewer to investigate individual connections, compare post-quantum readiness, and check captured traffic against your policies.

## Get started on Windows

1. Download `Cipherazzi-win-x64.msi` and open it on an x64 Windows PC. Keep **Collector** and **Viewer** selected and approve the administrator prompt. The Collector starts in the background when setup finishes. [Get the installer from GitHub Releases](https://github.com/NoMoreFood/Cipherazzi/releases).
2. Open **Cipherazzi Viewer** from the Start menu. Choose **Connect**, select **SQLite**, then browse to the default capture journal, `C:\ProgramData\Cipherazzi\capture.db`.
3. With **Live** enabled, open a new HTTPS connection from the app you want to investigate. In **Connections**, search for the server name or process and select a row to see its details.
4. If the connection is missing, try **Refresh** and check **Capture health** for the active capture source or signs of packet loss. [Troubleshoot a capture](docs/Viewer.md#check-a-quiet-or-incomplete-capture).

To review captures from another computer, you can install **Viewer** by itself. It opens existing SQLite journals and connects to shared SQL Server or PostgreSQL databases.

## Understand what you see

A visible TLS server hello shows which settings the server selected. Use endpoint telemetry for reported handshake completion or peer verification. If a field is empty, check which sources can supply it before drawing a conclusion. [Capture coverage and limitations](docs/Coverage.md).

Ordinary capture stores connection metadata and public certificates. You can enable HTTP Spy when you need request and response contents for troubleshooting. [HTTP Spy setup and data handling](docs/Deployment.md#http-spy).

## Common tasks

- [Investigate connections, view certificates, and export results](docs/Viewer.md)
- [Look up cryptographic settings, status messages, and abbreviations](https://github.com/NoMoreFood/Cipherazzi/wiki)
- [Compare post-quantum readiness before and after a change](docs/Viewer.md#post-quantum-readiness-and-baselines)
- [Check traffic against a policy](docs/Viewer.md#policies-and-findings)
- [Deploy continuous capture and share results across computers](docs/Deployment.md)
- [Add handshake evidence from Windows, Java, or your application](docs/EndpointTelemetry.md)
- [Send events to syslog or Windows Event Log](docs/Publishing.md)

## Build from source

[Build, package, and verify Cipherazzi](Build/README.md).
