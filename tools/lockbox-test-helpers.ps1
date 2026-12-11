# Helpers shared by the load scripts (load-test.ps1, winfsp-tests.ps1,
# soak.ps1). Dot-source this file: . "$PSScriptRoot\lockbox-test-helpers.ps1"
#
# They run lockbox.exe with the password on standard input (lockbox reads one
# line per password from a pipe), so nothing waits for a person.

Set-StrictMode -Version Latest

# Settings for test vaults: the smallest Argon2id settings, so opening a
# vault takes a moment rather than a second. Never use these for real files.
function Initialize-LockboxConfig([string]$Dir) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    Set-Content -Path (Join-Path $Dir 'settings.txt') -Encoding ascii -Value @(
        'kdf_memory_kib=65536', 'kdf_iterations=3', 'kdf_parallelism=4')
    $env:LOCKBOX_CONFIG_DIR = $Dir
}

# Runs lockbox with $Arguments, writing $InputText to its standard input.
# Returns an object with ExitCode, StdOut and StdErr.
function Invoke-Lockbox {
    param([string]$Exe, [string[]]$Arguments, [string]$InputText = '')
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Exe)
    foreach ($a in $Arguments) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    try { $p.StandardInput.Write($InputText); $p.StandardInput.Close() } catch { }
    $p.WaitForExit()
    [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $out.Result; StdErr = $err.Result }
}

function Assert-LockboxOk($Result, [string]$What) {
    if ($Result.ExitCode -ne 0) {
        throw "lockbox $What failed (exit $($Result.ExitCode)):`n$($Result.StdOut)`n$($Result.StdErr)"
    }
}

# Starts `lockbox unlock <vault> [extra]` in the background and waits until it
# prints where the vault opened. Returns an object with Process, MountPoint
# and StdErr (a task that completes when the process exits).
function Start-LockboxUnlock {
    param([string]$Exe, [string]$Vault, [string]$Password, [string[]]$Extra = @())
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Exe)
    $psi.ArgumentList.Add('unlock')
    $psi.ArgumentList.Add($Vault)
    foreach ($a in $Extra) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $err = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.WriteLine($Password)
    $p.StandardInput.Close()
    $line = $p.StandardOutput.ReadLineAsync()
    if (-not $line.Wait(180000) -or [string]::IsNullOrWhiteSpace($line.Result)) {
        if (-not $p.HasExited) { $p.Kill() }
        $p.WaitForExit()
        throw "lockbox unlock didn't open $Vault`n$($err.Result)"
    }
    # Keep reading stdout so the process never blocks on a full pipe.
    $null = $p.StandardOutput.ReadToEndAsync()
    [pscustomobject]@{ Process = $p; MountPoint = $line.Result.Trim(); StdErr = $err }
}

# Closes an open vault with `lockbox lock`, retrying while a program still
# holds a file open on it, and waits for the unlock process to end. Returns
# what the unlock process wrote to stderr.
function Close-LockboxVault {
    param([string]$Exe, [string]$Vault, $Unlocked, [int]$TimeoutSeconds = 300)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        # Already closed (an earlier `lockbox lock` did it).
        if ($Unlocked.Process.HasExited) { break }
        $r = Invoke-Lockbox -Exe $Exe -Arguments @('lock', $Vault)
        if ($r.ExitCode -eq 0 -or $r.StdErr -match 'already locked') { break }
        if ((Get-Date) -gt $deadline) {
            throw "lockbox lock couldn't close $Vault`n$($r.StdErr)"
        }
        Write-Host "lock didn't close the vault yet (files in use?): $($r.StdErr.Trim())"
        Start-Sleep -Seconds 10
    }
    if (-not $Unlocked.Process.WaitForExit(120000)) {
        throw 'lockbox unlock kept running after lock'
    }
    if ($Unlocked.Process.ExitCode -ne 0) {
        throw "lockbox unlock exited with $($Unlocked.Process.ExitCode):`n$($Unlocked.StdErr.Result)"
    }
    $Unlocked.StdErr.Result
}

# Every file and folder under $Root, sorted: "D <path>" for a folder and
# "F <path> <sha256>" for a file. Paths are relative, with "\".
function Get-TreeManifest([string]$Root) {
    $full = (Resolve-Path -LiteralPath $Root).ProviderPath.TrimEnd('\')
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $lines = foreach ($item in Get-ChildItem -LiteralPath $full -Recurse -Force) {
        $rel = $item.FullName.Substring($full.Length + 1)
        if ($item.PSIsContainer) {
            "D $rel"
        } else {
            $s = [System.IO.File]::OpenRead($item.FullName)
            try { $h = [System.Convert]::ToHexString($sha.ComputeHash($s)) } finally { $s.Dispose() }
            "F $rel $h"
        }
    }
    $sha.Dispose()
    $lines | Sort-Object
}

# Lines in one manifest and not the other, for an error message.
function Compare-Manifest($Expected, $Actual, [int]$Max = 40) {
    $diff = Compare-Object -ReferenceObject @($Expected) -DifferenceObject @($Actual)
    if (-not $diff) { return $null }
    ($diff | Select-Object -First $Max | ForEach-Object {
        if ($_.SideIndicator -eq '<=') { "missing or changed: $($_.InputObject)" }
        else { "unexpected: $($_.InputObject)" }
    }) -join "`n"
}

# Problems the mount reported on stderr that mean lost or refused data.
function Find-MountProblems([string]$StdErr) {
    @($StdErr -split "`r?`n" | Where-Object {
        $_ -match "couldn't be saved|damaged|skipped|failed authentication"
    })
}
