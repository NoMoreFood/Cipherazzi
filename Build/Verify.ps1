param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [switch]$UiTests
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$cipherRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$native = Join-Path $cipherRoot "Build/Temp/bin/$Configuration"
$managed = Join-Path $cipherRoot 'Build/Temp/managed/bin'
$configurationFolder = $Configuration.ToLowerInvariant()
$output = Join-Path $cipherRoot ('Build/Temp/Work/checks-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $output | Out-Null

function Check([string]$Executable, [string[]]$Arguments)
{
    & $Executable @Arguments
    if ($LASTEXITCODE) { throw "Check failed: $Executable $Arguments" }
}

# Build realistic offline journals through the collector and use fresh outputs for every check.
$python = (Get-Command python -ErrorAction Stop).Source
Check (Join-Path $native 'Cipherazzi.Tests.exe') @()
Check $python @((Join-Path $cipherRoot 'Test/Integration/CollectorLifecycle.py'),
    (Join-Path $native 'Cipherazzi.Collector.exe'), (Join-Path $output 'collector-lifecycle'))
Check $python @((Join-Path $cipherRoot 'Test/Integration/Pcapng.py'),
    (Join-Path $native 'Cipherazzi.Collector.exe'), (Join-Path $output 'pcapng'))
$endpoint = Join-Path $output 'endpoints.db'
$negotiation = Join-Path $output 'negotiations.db'
$migration = Join-Path $output 'migration.db'
$pcap = Join-Path $output 'negotiations.pcap'
Check (Join-Path $native 'Cipherazzi.Tests.exe') @('--endpoint-integration', $endpoint)
Check (Join-Path $native 'Cipherazzi.Tests.exe') @('--import-endpoints',
    (Join-Path $cipherRoot 'Test/Fixtures/vpn'), (Join-Path $output 'vpn.db'))
Check $python @((Join-Path $cipherRoot 'Test/Integration/NegotiationFixture.py'), $pcap)
Check (Join-Path $native 'Cipherazzi.Collector.exe') @('--replay', $pcap, '--db', $negotiation)
Check $python @((Join-Path $cipherRoot 'Test/Integration/MigrationFixture.py'), $endpoint, $migration,
    '--certificate-source', $negotiation, '--count', '1000')
Check $python @((Join-Path $cipherRoot 'Test/Integration/Applications.py'),
    (Join-Path $native 'Cipherazzi.Collector.exe'), (Join-Path $output 'applications'))
Check $python @((Join-Path $cipherRoot 'Test/Integration/TransportProtocols.py'),
    (Join-Path $native 'Cipherazzi.Collector.exe'), (Join-Path $output 'transports'))
Check $python @((Join-Path $cipherRoot 'Test/Integration/ServerIdentity.py'),
    (Join-Path $native 'Cipherazzi.Collector.exe'), (Join-Path $output 'identity'))
Check $python @((Join-Path $cipherRoot 'Test/Integration/HttpMonitoring.py'),
    '--collector', (Join-Path $native 'Cipherazzi.Collector.exe'), '--output', (Join-Path $output 'http'))
if ((& $python -c "import importlib.util; print(int(importlib.util.find_spec('hpack') is not None))") -eq '1')
{
    Check $python @((Join-Path $cipherRoot 'Test/Integration/Http2Monitoring.py'),
        '--collector', (Join-Path $native 'Cipherazzi.Collector.exe'), '--output', (Join-Path $output 'http2'))
}
else { Write-Host 'HTTP/2 replay requires the Python hpack package. Skipping.' }
$httpSpy = Join-Path $output 'httpspy'
Check $python @((Join-Path $cipherRoot 'Test/Integration/HttpSpy.py'),
    '--collector', (Join-Path $native 'Cipherazzi.Collector.exe'), '--output', $httpSpy)
Check $python @((Join-Path $cipherRoot 'Test/Integration/Http3.py'),
    '--collector', (Join-Path $native 'Cipherazzi.Collector.exe'), '--output', (Join-Path $output 'http3'))
Check (Join-Path $native 'Cipherazzi.Tests.exe') @('--live-keylog', (Join-Path $httpSpy 'httpspy.pcap'),
    (Join-Path $httpSpy 'secrets.log'))
$database = Join-Path $managed "DatabaseLab/$configurationFolder/DatabaseLab.exe"
Check $database @('--verify-offline', $endpoint, $migration, $output)
Check (Join-Path $managed "Publishing/$configurationFolder/Publishing.exe") @(
    (Join-Path $managed "Cipherazzi.Publisher/$configurationFolder/Cipherazzi.Publisher.exe"),
    (Join-Path $native 'Cipherazzi.Collector.exe'), (Join-Path $output 'publishing'),
    '--identity', (Join-Path $output 'identity/identity.db'))

# Exercise live refresh, protocol rendering, and scaled layouts without touching user settings or live capture.
if ($UiTests)
{
    $viewer = Join-Path $managed "Cipherazzi.UiTests/$configurationFolder/Cipherazzi.UiTests.exe"
    Check $viewer @($migration, (Join-Path $output 'ui'))
    Check $viewer @('--refresh-ui', $migration, (Join-Path $output 'refresh-ui'))
    Check $viewer @('--protocol-ui', $negotiation, (Join-Path $output 'protocol-ui'), '--negotiation')
    Check $viewer @('--performance-ui', $endpoint, (Join-Path $output 'endpoint-ui'))
    Check $viewer @('--httpspy-ui', (Join-Path $httpSpy 'secrets.db'), (Join-Path $output 'httpspy-ui'))
    Check $viewer @('--collector-ui', (Join-Path $native 'Cipherazzi.Collector.exe'), $httpSpy,
        (Join-Path $output 'collector-ui'), $migration)
    Check $viewer @('--migration-ui', $migration, (Join-Path $output 'migration-ui'))
    Check $viewer @('--configuration-ui', $migration, (Join-Path $output 'configuration-ui'))
    Check $viewer @('--source-ui', $migration, (Join-Path $output 'source-ui'))
    Check $viewer @('--layout-audit', $migration, (Join-Path $output 'layout'))
}
Remove-Item -LiteralPath $output -Recurse -Force
Write-Host "All verification checks passed."
