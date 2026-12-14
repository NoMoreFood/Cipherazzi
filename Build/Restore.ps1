param([string]$LoopbackOutput)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$cipherRoot = Split-Path $PSScriptRoot
$cipherDependencies = Join-Path $cipherRoot 'Build/Temp/dependencies'
$cipherArchives = Join-Path $cipherDependencies 'archives'
New-Item -ItemType Directory -Force $cipherArchives | Out-Null

# Pin source archives and verify their contents before making them available to the compiler.
$cipherPackages = @(
    @('sqlite', 'https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip',
        'c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782', 'sqlite-amalgamation-3550000'),
    @('windivert', 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip',
        '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15', 'WinDivert-2.2.2-A')
)
foreach ($cipherPackage in $cipherPackages)
{
    $cipherName, $cipherUrl, $cipherHash, $cipherFolder = $cipherPackage
    $cipherDestination = Join-Path $cipherDependencies $cipherName
    $cipherStamp = Join-Path $cipherDestination '.archive.sha256'
    if ((Test-Path -LiteralPath $cipherStamp) -and
        (Get-Content -LiteralPath $cipherStamp -Raw).Trim() -eq $cipherHash)
    {
        continue
    }
    $cipherArchive = Join-Path $cipherArchives ([Uri]$cipherUrl).Segments[-1]
    if (!(Test-Path -LiteralPath $cipherArchive) -or
        (Get-FileHash -LiteralPath $cipherArchive -Algorithm SHA256).Hash -ne $cipherHash)
    {
        Write-Host "Downloading $cipherName..."
        Invoke-WebRequest -Uri $cipherUrl -OutFile "$cipherArchive.download"
        if ((Get-FileHash -LiteralPath "$cipherArchive.download" -Algorithm SHA256).Hash -ne $cipherHash)
        {
            Remove-Item -LiteralPath "$cipherArchive.download" -Force
            throw "Dependency hash mismatch: $cipherArchive"
        }
        Move-Item -LiteralPath "$cipherArchive.download" -Destination $cipherArchive -Force
    }

    # Extract into a fresh sibling and replace only this dependency's generated directory.
    $cipherTemporary = Join-Path $cipherDependencies "$cipherName.extract"
    foreach ($cipherPath in @($cipherTemporary, $cipherDestination))
    {
        $cipherResolved = [IO.Path]::GetFullPath($cipherPath)
        if (![IO.Path]::GetDirectoryName($cipherResolved).Equals(
            [IO.Path]::GetFullPath($cipherDependencies), [StringComparison]::OrdinalIgnoreCase))
        {
            throw 'The dependency destination is outside the build directory.'
        }
        if (Test-Path -LiteralPath $cipherResolved)
        {
            Remove-Item -LiteralPath $cipherResolved -Recurse -Force
        }
    }
    New-Item -ItemType Directory $cipherTemporary | Out-Null
    & tar.exe -xf $cipherArchive -C $cipherTemporary
    if ($LASTEXITCODE) { throw "Dependency extraction failed: $cipherName" }
    Move-Item -LiteralPath (Join-Path $cipherTemporary $cipherFolder) -Destination $cipherDestination
    Remove-Item -LiteralPath $cipherTemporary
    # Fresh source files must invalidate compiler outputs even when the archive contains older timestamps.
    $cipherRestored = [DateTime]::UtcNow
    Get-ChildItem -LiteralPath $cipherDestination -File -Recurse | ForEach-Object {
        $_.LastWriteTimeUtc = $cipherRestored
    }
    Set-Content -LiteralPath $cipherStamp -Value $cipherHash -Encoding ascii
}

if ($LoopbackOutput)
{
    # Leave an identical loaded driver in place even when archive timestamps differ.
    New-Item -ItemType Directory -Force $LoopbackOutput | Out-Null
    foreach ($cipherFile in @('x64/WinDivert.dll', 'x64/WinDivert64.sys', 'LICENSE'))
    {
        $cipherSource = Join-Path $cipherDependencies "windivert/$cipherFile"
        $cipherTarget = Join-Path $LoopbackOutput ([IO.Path]::GetFileName($cipherFile))
        if ((Test-Path -LiteralPath $cipherTarget) -and
            (Get-FileHash -LiteralPath $cipherSource).Hash -eq (Get-FileHash -LiteralPath $cipherTarget).Hash)
        {
            continue
        }
        Copy-Item -LiteralPath $cipherSource -Destination $cipherTarget -Force
    }
}
