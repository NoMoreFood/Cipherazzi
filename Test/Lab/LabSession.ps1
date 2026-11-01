function Wait-LabSession($Lab, [pscredential]$Credential, [int]$Attempts = 90, [scriptblock]$Ready)
{
    for ($attempt = 0; $attempt -lt $Attempts; ++$attempt)
    {
        $candidate = $null
        try
        {
            $candidate = New-PSSession -VMId $Lab.id -Credential $Credential -ErrorAction Stop
            if (!$Ready -or (& $Ready $candidate)) { return $candidate }
        }
        catch {}
        if ($candidate) { Remove-PSSession $candidate }
        Start-Sleep -Seconds 1
    }
    throw 'The lab VM did not become ready.'
}

# Restore the original power state if startup fails. Callers own the VM and session after a successful connection.
function Open-LabSession($Lab, [pscredential]$Credential, [int]$Attempts = 90, [scriptblock]$Ready)
{
    $vm = Get-VM -Id $Lab.id
    if ($vm.Name -ne $Lab.name) { throw 'The lab VM identity does not match.' }
    $started = $vm.State -eq 'Off'
    if ($started) { Start-VM -VM $vm }
    try
    {
        $session = Wait-LabSession $Lab $Credential $Attempts $Ready
        return [pscustomobject]@{ Vm = $vm; Session = $session; Started = $started }
    }
    catch
    {
        if ($started) { Stop-VM -VM $vm -Force }
        throw
    }
}

function Copy-LabCollector([string]$Source, [string]$Destination, $Session)
{
    Copy-Item -LiteralPath (Join-Path $Source 'Cipherazzi.Collector.exe'), (Join-Path $Source 'CipherazziLoopback') `
        -Destination $Destination -ToSession $Session -Recurse
}

# Keep the OpenSSL runtime local to the disposable test tools and fail before starting capture.
function Copy-LabOpenSsl([string]$Source, [string]$Destination, $Session)
{
    Invoke-Command -Session $Session -ArgumentList $Destination -ScriptBlock {
        param($Destination)
        New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    }
    Copy-Item -Path (Join-Path $Source '*') -Destination $Destination -Recurse -Force -ToSession $Session
    if (-not (Test-Path -LiteralPath (Join-Path $Source 'vcruntime140.dll')))
    {
        Copy-Item -LiteralPath "$env:SystemRoot\System32\vcruntime140.dll" `
            -Destination $Destination -ToSession $Session
    }
    Invoke-Command -Session $Session -ArgumentList $Destination -ScriptBlock {
        param($Destination)
        $process = Start-Process "$Destination\openssl.exe" -ArgumentList 'version' -WindowStyle Hidden `
            -PassThru -RedirectStandardOutput "$Destination\version.stdout" `
            -RedirectStandardError "$Destination\version.stderr"
        $null = $process.Handle
        try
        {
            if (-not $process.WaitForExit(10000)) { throw 'The OpenSSL runtime check timed out.' }
            if ($process.ExitCode) { throw "OpenSSL could not load its runtime (exit $($process.ExitCode))." }
        }
        finally
        {
            if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
            $process.Dispose()
        }
    }
}
