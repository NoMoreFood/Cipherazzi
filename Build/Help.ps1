param([Parameter(Mandatory)][string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Render the wiki snapshot that belongs to this build, including its tables and internal links.
$markdown = Join-Path $PSScriptRoot '../docs/wiki/Home.md'
$body = (ConvertFrom-Markdown -LiteralPath $markdown).Html
$style = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Help.css') -Raw
$html = @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Cipherazzi Cryptography Guide</title>
<style>$style</style>
</head>
<body>$body</body>
</html>
"@

# Print with an isolated profile so a running browser cannot absorb the command or prompt the build.
$edge = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) |
    ForEach-Object { Join-Path $_ 'Microsoft/Edge/Application/msedge.exe' } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (!$edge) { throw 'Microsoft Edge is required to print the Cipherazzi wiki for the installer.' }
$work = [IO.Directory]::CreateTempSubdirectory('CipherazziHelp-')
try
{
    $page = Join-Path $work.FullName 'guide.html'
    $profile = Join-Path $work.FullName 'profile'
    $pdf = Join-Path $work.FullName 'Cipherazzi.Help.pdf'
    Set-Content -LiteralPath $page -Value $html -Encoding utf8
    $arguments = '--headless', '--no-first-run', '--disable-extensions', '--disable-background-networking',
        '--no-pdf-header-footer', "--user-data-dir=`"$profile`"", "--print-to-pdf=`"$pdf`"", ([Uri]$page).AbsoluteUri
    $process = Start-Process -FilePath $edge -ArgumentList $arguments -PassThru -WindowStyle Hidden
    if (!$process.WaitForExit(60000))
    {
        $process.Kill($true)
        throw 'Timed out printing the Cipherazzi wiki.'
    }
    if ($process.ExitCode -or !(Test-Path -LiteralPath $pdf -PathType Leaf))
    {
        throw "Could not print the Cipherazzi wiki (exit code $($process.ExitCode))."
    }
    Copy-Item -LiteralPath $pdf -Destination (Join-Path $OutputDirectory 'Cipherazzi.Help.pdf') -Force
}
finally
{
    if ($work.Parent.FullName -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()))
    {
        Remove-Item -LiteralPath $work.FullName -Recurse -Force
    }
}
