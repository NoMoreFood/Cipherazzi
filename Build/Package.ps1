param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [ValidatePattern('^\d+\.\d+\.\d+$')][string]$ProductVersion = '1.4.0',
    [ValidateSet('true', 'false')][string]$SignArtifacts = 'false'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$cipherRoot = Split-Path $PSScriptRoot
$cipherBuild = [IO.Path]::GetFullPath((Join-Path $cipherRoot 'Build/Temp'))
$cipherStage = [IO.Path]::GetFullPath((Join-Path $cipherBuild "package/$Configuration"))
if (!$cipherStage.StartsWith("$cipherBuild\", [StringComparison]::OrdinalIgnoreCase))
{
    throw 'The package destination is outside the build directory.'
}
if (Test-Path -LiteralPath $cipherStage) { Remove-Item -LiteralPath $cipherStage -Recurse -Force }
New-Item -ItemType Directory -Force $cipherStage | Out-Null

# Bind the Viewer to the exact Collector distributed with it, including its signature when present.
$cipherCollector = Join-Path $cipherStage 'Cipherazzi.Collector.exe'
Copy-Item -LiteralPath (Join-Path $cipherBuild "bin/$Configuration/Cipherazzi.Collector.exe") `
    -Destination $cipherCollector
if ($SignArtifacts -eq 'true')
{
    & (Join-Path $PSScriptRoot 'Sign.ps1') -Path $cipherCollector
}
$cipherCollectorHash = (Get-FileHash -LiteralPath $cipherCollector -Algorithm SHA256).Hash

# Publish each application into an isolated directory before collecting the installer payload.
foreach ($cipherApplication in @('Viewer', 'Relay', 'Publisher'))
{
    $cipherProject = Join-Path $cipherRoot "Source/$cipherApplication/Cipherazzi.$cipherApplication.csproj"
    $cipherPublish = Join-Path $cipherBuild "publish/$Configuration/$cipherApplication"
    dotnet publish $cipherProject -c $Configuration -p:RestoreLockedMode=true `
        -p:DebugType=None -p:DebugSymbols=false "-p:ProductVersion=$ProductVersion" `
        "-p:CollectorSha256=$cipherCollectorHash" -o $cipherPublish
    if ($LASTEXITCODE) { throw "$cipherApplication publishing failed." }
    Copy-Item -LiteralPath (Join-Path $cipherPublish "Cipherazzi.$cipherApplication.exe") -Destination $cipherStage
}

# The managed applications share the same native database libraries beside their executables.
foreach ($cipherFile in 'Cipherazzi.Viewer.config', 'e_sqlite3.dll', 'Microsoft.Data.SqlClient.SNI.dll')
{
    Copy-Item -LiteralPath (Join-Path $cipherBuild "publish/$Configuration/Viewer/$cipherFile") `
        -Destination $cipherStage
}
Copy-Item -LiteralPath (Join-Path $cipherBuild "bin/$Configuration/CipherazziLoopback") `
    -Destination $cipherStage -Recurse
foreach ($cipherFile in @('Source/Collector/EndpointReport.schema.json',
    'Source/Collector/VpnEndpointReport.schema.json',
    'Source/Collector/RawEndpointReport.schema.json', 'Source/Publisher/Event.schema.json'))
{
    Copy-Item -LiteralPath (Join-Path $cipherRoot $cipherFile) -Destination $cipherStage
}
Copy-Item -Path (Join-Path $cipherRoot 'Source/Deployment/*.example.json') -Destination $cipherStage
if ($SignArtifacts -eq 'true')
{
    $cipherSignFiles = Get-ChildItem -LiteralPath $cipherStage -Filter 'Cipherazzi.*.exe' |
        Where-Object { $_.FullName -ne $cipherCollector }
    & (Join-Path $PSScriptRoot 'Sign.ps1') -Path $cipherSignFiles.FullName
}

# Expose the same signed payload beside the MSI for portable deployment.
$cipherDistribution = Join-Path $cipherRoot 'Build/Output'
New-Item -ItemType Directory -Force $cipherDistribution | Out-Null
# Windows keeps the driver image locked while it is loaded. Preserve only an identical copy.
$cipherDriver = 'CipherazziLoopback/WinDivert64.sys'
$cipherInstalled = Join-Path $cipherDistribution $cipherDriver
$cipherExclude = @()
if ((Test-Path -LiteralPath $cipherInstalled -PathType Leaf) -and
    (Get-FileHash -LiteralPath $cipherInstalled).Hash -eq
    (Get-FileHash -LiteralPath (Join-Path $cipherStage $cipherDriver)).Hash)
{
    $cipherExclude += Split-Path -Leaf $cipherDriver
}
Get-ChildItem -LiteralPath $cipherStage |
    Copy-Item -Destination $cipherDistribution -Recurse -Force -Exclude $cipherExclude
