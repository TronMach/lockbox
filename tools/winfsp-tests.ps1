<#
.SYNOPSIS
Runs WinFsp's own test suite (winfsp-tests, and fsbench if the release has
it) against an open Lockbox vault, then locks and verifies the vault.

.DESCRIPTION
winfsp-tests is downloaded from the WinFsp release ($TestsZip). It runs in
"--external --resilient" mode, which tests whatever file system the current
folder is on (here: an open vault on a drive letter), the same way WinFsp's
own CI tests NTFS and its samples.

Tests the mount doesn't support on purpose (security descriptors, alternate
data streams, attributes other than the modified time, short names, reparse
points, ...) are listed in tools/winfsp-tests-exclusions.txt with the reason
for each; everything else must pass.

The full output is saved to <Work>\winfsp-tests.log (and fsbench-*.log).

.EXAMPLE
pwsh tools/winfsp-tests.ps1 -Lockbox target\release\lockbox.exe -Work D:\lbwinfsp
#>
param(
    [Parameter(Mandatory)] [string]$Lockbox,
    [Parameter(Mandatory)] [string]$Work,
    [string]$TestsZip = 'https://github.com/winfsp/winfsp/releases/download/v2.1/winfsp-tests-2.1.25156.zip',
    [int]$TimeoutMinutes = 40
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\lockbox-test-helpers.ps1"

$Lockbox = (Resolve-Path $Lockbox).ProviderPath
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Work = (Resolve-Path $Work).ProviderPath
$password = 'winfsp tests password'
Initialize-LockboxConfig (Join-Path $Work 'config')

# The test programs.
$tools = Join-Path $Work 'winfsp-tests'
$zip = Join-Path $Work 'winfsp-tests.zip'
Invoke-WebRequest -Uri $TestsZip -OutFile $zip
Expand-Archive -Path $zip -DestinationPath $tools -Force
Write-Host 'The tests archive holds:'
Get-ChildItem -Recurse $tools | ForEach-Object { Write-Host "  $($_.FullName.Substring($tools.Length))" }
$testsExe = Get-ChildItem -Recurse $tools -Filter 'winfsp-tests-x64.exe' | Select-Object -First 1
if (-not $testsExe) { throw 'winfsp-tests-x64.exe is not in the archive' }
# The test program links to WinFsp's DLL; put the installed one beside it.
$installDir = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\WinFsp' -Name InstallDir).InstallDir
Copy-Item (Join-Path $installDir 'bin\winfsp-x64.dll') $testsExe.DirectoryName
$fsbench = Get-ChildItem -Recurse $tools -Filter 'fsbench-x64.exe' | Select-Object -First 1

# The exclusions: one test name (wildcards allowed) per line, then "#" and why.
$exclusions = @(Get-Content "$PSScriptRoot\winfsp-tests-exclusions.txt" |
    ForEach-Object { ($_ -split '#', 2)[0].Trim() } | Where-Object { $_ })

# An open vault on a drive letter.
$folder = Join-Path $Work 'Tests'
$vault = "$folder.lockbox"
New-Item -ItemType Directory -Path $folder | Out-Null
Set-Content -Path (Join-Path $folder 'seed.txt') -Value 'seed'
Assert-LockboxOk (Invoke-Lockbox -Exe $Lockbox -Arguments @('lock', $folder, '--recovery-key-out', (Join-Path $Work 'recovery.txt')) -InputText "$password`n$password`n") 'lock'
$open = Start-LockboxUnlock -Exe $Lockbox -Vault $vault -Password $password -Extra @('--drive', 'L:')
Write-Host "Vault open at $($open.MountPoint)"

function Invoke-WithTimeout([string]$Exe, [string[]]$Arguments, [string]$Dir, [string]$Log, [int]$Minutes) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Exe)
    foreach ($a in $Arguments) { $psi.ArgumentList.Add($a) }
    $psi.WorkingDirectory = $Dir
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    $finished = $p.WaitForExit($Minutes * 60000)
    if (-not $finished) { $p.Kill($true); $p.WaitForExit() }
    $text = $out.Result + $err.Result
    Set-Content -Path $Log -Value $text
    [pscustomobject]@{ Finished = $finished; ExitCode = $p.ExitCode; Output = $text }
}

$failed = [System.Collections.Generic.List[string]]::new()
try {
    $testDir = Join-Path $open.MountPoint 'winfsp-tests'
    New-Item -ItemType Directory -Path $testDir | Out-Null
    $arguments = @('--external', '--resilient') + ($exclusions | ForEach-Object { "-$_" })
    Write-Host "winfsp-tests-x64 $($arguments -join ' ')"
    $run = Invoke-WithTimeout $testsExe.FullName $arguments $testDir (Join-Path $Work 'winfsp-tests.log') $TimeoutMinutes
    Write-Host $run.Output
    $kos = @($run.Output -split "`r?`n" | Where-Object { $_ -match '\bKO\b' })
    if (-not $run.Finished) { $failed.Add("winfsp-tests didn't finish in $TimeoutMinutes minutes") }
    elseif ($run.ExitCode -ne 0 -or $kos) {
        $failed.Add("winfsp-tests failed (exit $($run.ExitCode)):`n$($kos -join "`n")")
    }

    if ($fsbench) {
        foreach ($side in @(@{ Name = 'vault'; Dir = (Join-Path $open.MountPoint 'fsbench') },
                            @{ Name = 'plain'; Dir = (Join-Path $Work 'fsbench-plain') })) {
            New-Item -ItemType Directory -Force -Path $side.Dir | Out-Null
            $b = Invoke-WithTimeout $fsbench.FullName @() $side.Dir (Join-Path $Work "fsbench-$($side.Name).log") 20
            Write-Host "fsbench on the $($side.Name) folder:`n$($b.Output)"
            if (-not $b.Finished -or $b.ExitCode -ne 0) { $failed.Add("fsbench on the $($side.Name) folder failed or didn't finish") }
        }
    } else {
        Write-Host 'fsbench is not in this archive; skipped.'
    }
} finally {
    $stderr = Close-LockboxVault -Exe $Lockbox -Vault $vault -Unlocked $open
    if ($stderr.Trim()) { Write-Host "lockbox unlock said:`n$stderr" }
}

# Whatever the tests left in the vault must still check out.
$v = Invoke-Lockbox -Exe $Lockbox -Arguments @('verify', $vault) -InputText "$password`n"
Write-Host $v.StdOut $v.StdErr
if ($v.ExitCode -ne 0) { $failed.Add('lockbox verify failed after the tests') }

if ($env:GITHUB_STEP_SUMMARY) {
    $summary = if ($failed.Count) { "### WinFsp tests: failed`n`n``````n$($failed -join "`n")`n``````" } else { '### WinFsp tests: passed' }
    Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value "$summary`n`nExcluded: $($exclusions -join ', ')"
}
if ($failed.Count) { throw ($failed -join "`n") }
Write-Host 'WinFsp tests passed.'
