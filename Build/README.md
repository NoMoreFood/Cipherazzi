# Build and package Cipherazzi

## Requirements

Build on x64 Windows with Visual Studio 2026 or Build Tools, the Desktop development with C++ workload, and the Windows SDK. The build script finds MSBuild through Visual Studio Installer.

Install the .NET 10 SDK, PowerShell 7, and Python 3.12 or newer. Put PowerShell and Python on PATH for build orchestration and offline fixtures. The build needs access to the dependency and NuGet feeds or a populated cache.

## Build and verify

Run these commands from the repository root.

```powershell
.\Build\Build.ps1
.\Build\Build.ps1 -Configuration Debug
```

Release output is written to `Build\Temp\bin\Release` and `Build\Temp\managed\bin`. The script builds the native and managed projects and runs offline checks. Add `-UiTests` for desktop workflows and scaled layout checks on an interactive Windows desktop. Use `-SkipTests` to skip verification. [Verification and performance checks](../Test/README.md).

## Publish applications or an installer

```powershell
.\Build\Build.ps1 -Publish
.\Build\Build.ps1 -Installer
```

`-Publish` places the standalone x64 applications in `Build\Output`. `-Installer` publishes the applications and creates `Build\Output\Cipherazzi-win-x64.msi`. Published managed applications bundle their runtime. Framework-dependent build output requires the corresponding .NET runtime.

The installer build uses Microsoft Edge in headless mode to print the [wiki source](../docs/wiki/Home.md) as `Cipherazzi.Help.pdf` for the optional **Offline Help (PDF)** feature. Keep this file in sync with [Wiki Home](https://github.com/NoMoreFood/Cipherazzi/wiki) so each build includes the guide for that version.

`Build/ManagedApp.props` sets the Windows runtime and single-file publish options for the Viewer, Relay, and Publisher. Keep those options in the application projects so the shared data library restores with the same dependency lock file during builds and publishing.

Use `-ProductVersion` to set the package version and `-Sign` when publishing or creating an installer with code signing. [Install and use Cipherazzi](../docs/Deployment.md).

## Source directories

| Directory | Contents |
| --- | --- |
| [Collector](../Source/Collector/) | Windows capture, protocol inspection, process attribution, storage, retention, and service support. |
| [Data](../Source/Data/) | Database access, replication, evidence interpretation, and policy evaluation. |
| [Viewer](../Source/Viewer/) | Windows desktop application and default configuration. |
| [Relay](../Source/Relay/) | Database replication application. |
| [Publisher](../Source/Publisher/) | Syslog and Windows Event Log publishing application and event schema. |
| [Shared](../Source/Shared/) | Service deployment and file permission helpers. |
| [Deployment](../Source/Deployment/) | Example collector, relay, and publisher configurations. |
| [Assets](../Source/Assets/) | Application and installer artwork. |
| [Installer](../Source/Installer/) | WiX MSI project. |
| [Test](../Test/) | Native checks, clients, integration harnesses, and lab automation. |
