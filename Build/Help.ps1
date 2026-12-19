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
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process -FilePath $edge -ArgumentList $arguments -PassThru -WindowStyle Hidden
    if (!$process.WaitForExit(60000))
    {
        $process.Kill($true)
        throw 'Timed out printing the Cipherazzi wiki.'
    }
    if ($process.ExitCode)
    {
        throw "Could not print the Cipherazzi wiki (exit code $($process.ExitCode))."
    }
    # Edge can hand printing to another process and exit before the PDF is created.
    while ($timer.ElapsedMilliseconds -lt 60000)
    {
        if ([IO.File]::Exists($pdf))
        {
            try
            {
                $bytes = [IO.File]::ReadAllBytes($pdf)
                if ($bytes.Length -ge 32 -and
                    [Text.Encoding]::ASCII.GetString($bytes, $bytes.Length - 32, 32).TrimEnd().EndsWith('%%EOF'))
                {
                    [IO.File]::WriteAllBytes((Join-Path $OutputDirectory 'Cipherazzi.Help.pdf'), $bytes)
                    return
                }
            }
            catch [IO.IOException] { if (($_.Exception.HResult -band 0xffff) -ne 32) { throw } }
        }
        Start-Sleep -Milliseconds 100
    }
    throw 'Timed out waiting for a complete Cipherazzi wiki PDF.'
}
finally
{
    if ($work.Name.StartsWith('CipherazziHelp-') -and
        $work.Parent.FullName -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()))
    {
        # The print worker can still be flushing its isolated profile after it closes the PDF.
        for ($attempt = 0; [IO.Directory]::Exists($work.FullName); ++$attempt)
        {
            try { Remove-Item -LiteralPath $work.FullName -Recurse -Force -ErrorAction Stop }
            catch
            {
                if ($attempt -ge 25) { throw }
                Start-Sleep -Milliseconds 200
            }
        }
    }
}
