<#
.SYNOPSIS
Overnight soak for JohnMark's PC (milestone 6): OpenBook's build and tests
in a loop inside an open test vault, with the vault locked and unlocked on a
timer the way the tray app will, watching for blue screens and errors.

.DESCRIPTION
Uses a TEST vault only (never one holding real files). The first run makes
it: locks an empty folder, opens it, and clones OpenBook into it from
-OpenBookRepo. Then, until -Hours have passed or something fails:

1. Open the vault at its folder path (`lockbox unlock`, in the background).
2. Start one cycle of work in the background: git status and checkout
   loops, `dotnet build`, then OpenBook's tests through its own script
   (`tools/run-tests.ps1 -Filter ... -NoBuild`, which caps the load).
3. When -LockEveryMinutes have passed, run `lockbox lock` as the tray's
   timer will, even if the work is still going. If lockbox refuses because
   files are in use, that is logged and it waits for the cycle to end, then
   locks.
4. `lockbox verify` the vault. Any failure stops the soak.
5. Look for new blue-screen dumps (C:\Windows\Minidump), new BugCheck
   events and new errors from WinFsp, NTFS or the disk in the System event
   log since the soak started. Anything found stops the soak.

Everything goes to <Work>\soak.log and a line per cycle to <Work>\soak.csv.
Stop it any time with Ctrl+C; then run `lockbox lock <vault>` if the vault is
still open.

.EXAMPLE
pwsh tools\soak.ps1 -Lockbox C:\src\lockbox\target\release\lockbox.exe -Work C:\LockboxSoak -OpenBookRepo C:\src\openbook -TestFilter "FullyQualifiedName~Ledger"
#>
param(
    [Parameter(Mandatory)] [string]$Lockbox,
    # Holds the test vault, its config, the logs. Not inside a vault.
    [Parameter(Mandatory)] [string]$Work,
    # Where to clone OpenBook from the first time (his checkout or the URL).
    [Parameter(Mandatory)] [string]$OpenBookRepo,
    # Passed to OpenBook's tools/run-tests.ps1 -Filter.
    [string]$TestFilter = 'FullyQualifiedName~Ledger',
    [double]$Hours = 8,
    [int]$LockEveryMinutes = 20,
    [string]$Password = 'soak test password',
    # Open the vault on this drive letter (e.g. O:) instead of at its
    # folder. Builds fail at a folder mount for now (docs/STATUS.md).
    [string]$Drive = ''
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\lockbox-test-helpers.ps1"

$Lockbox = (Resolve-Path $Lockbox).ProviderPath
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Work = (Resolve-Path $Work).ProviderPath
Initialize-LockboxConfig (Join-Path $Work 'config')
$folder = Join-Path $Work 'OpenBookVault'
$unlockExtra = if ($Drive) { @('--drive', $Drive.TrimEnd('\')) } else { @('--at-folder') }
$vault = "$folder.lockbox"
$log = Join-Path $Work 'soak.log'
$csv = Join-Path $Work 'soak.csv'
$started = Get-Date
$deadline = $started.AddHours($Hours)

function Write-Log([string]$Text) {
    $line = "$(Get-Date -Format s) $Text"
    Write-Host $line
    Add-Content -Path $log -Value $line
}

# Blue screens, and errors from the parts in the path of the vault's files.
function Find-SystemTrouble {
    $found = @()
    $dumps = Get-ChildItem 'C:\Windows\Minidump' -ErrorAction SilentlyContinue |
        Where-Object LastWriteTime -gt $started
    $found += $dumps | ForEach-Object { "new minidump: $($_.FullName)" }
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $started; Level = 1, 2 } -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -match 'BugCheck|WinFsp|Ntfs|disk|volmgr|Kernel-Power' -or $_.Id -eq 1001 }
    $found += $events | ForEach-Object { "event $($_.Id) from $($_.ProviderName) at $($_.TimeCreated): $(($_.Message -split "`n")[0])" }
    $found
}

# The work one cycle does, in its own process so the timer can lock while
# it runs.
$cycleScript = {
    param($OpenBook, $Filter)
    $ErrorActionPreference = 'Stop'
    Set-Location $OpenBook
    $out = [System.Collections.Generic.List[string]]::new()
    function Step($name, [scriptblock]$b) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $b 2>&1 | Out-Null
        $code = $LASTEXITCODE
        $out.Add("$name exit $code in $([math]::Round($sw.Elapsed.TotalSeconds))s")
        if ($code -ne 0) { throw "$name failed with exit code $code" }
    }
    Step 'git status' { git status --porcelain }
    $tags = @(git tag --sort=-creatordate | Select-Object -First 3)
    $branch = (git rev-parse --abbrev-ref HEAD).Trim()
    foreach ($t in $tags) { Step "git checkout $t" { git checkout --quiet $t } }
    Step "git checkout $branch" { git checkout --quiet $branch }
    Step 'dotnet build' { dotnet build --nologo -v q }
    Step 'run-tests' { powershell -NoProfile -File tools/run-tests.ps1 -Filter $Filter -NoBuild }
    $out
}

# First run: the test vault, with OpenBook in it.
if (-not (Test-Path $vault)) {
    Write-Log "making the test vault $vault"
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    Set-Content -Path (Join-Path $folder 'README.txt') -Value 'Lockbox soak test vault. No real files here.'
    Assert-LockboxOk (Invoke-Lockbox -Exe $Lockbox -Arguments @('lock', $folder, '--recovery-key-out', (Join-Path $Work 'recovery.txt')) -InputText "$Password`n$Password`n") 'lock'
    $open = Start-LockboxUnlock -Exe $Lockbox -Vault $vault -Password $Password -Extra $unlockExtra
    Write-Log "cloning OpenBook into the vault"
    git clone --quiet --no-local $OpenBookRepo (Join-Path $open.MountPoint 'openbook')
    if ($LASTEXITCODE -ne 0) { throw 'git clone failed' }
    $null = Close-LockboxVault -Exe $Lockbox -Vault $vault -Unlocked $open
}

if (-not (Test-Path $csv)) { Set-Content -Path $csv -Value 'start,cycle,work,lock_waited_s,verify,trouble' }
$cycle = 0
$trouble = @()
Write-Log "soak until $deadline, locking every $LockEveryMinutes minutes"
while ((Get-Date) -lt $deadline) {
    $cycle++
    $cycleStart = Get-Date
    $open = Start-LockboxUnlock -Exe $Lockbox -Vault $vault -Password $Password -Extra $unlockExtra
    Write-Log "cycle ${cycle}: open at $($open.MountPoint)"
    $job = Start-Job -ScriptBlock $cycleScript -ArgumentList (Join-Path $open.MountPoint 'openbook'), $TestFilter

    # The timer: lock when it fires, even mid-work.
    $lockAt = $cycleStart.AddMinutes($LockEveryMinutes)
    while ((Get-Date) -lt $lockAt -and $job.State -eq 'Running') { Start-Sleep -Seconds 5 }
    if ($job.State -eq 'Running') {
        Write-Log "cycle ${cycle}: timer fired while work is running; locking"
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Lockbox -Exe $Lockbox -Arguments @('lock', $vault)
    if ($r.ExitCode -ne 0) {
        Write-Log "cycle ${cycle}: lock refused ($($r.StdErr.Trim())); waiting for the work to finish"
        $null = Wait-Job $job
    }
    try {
        $stderr = Close-LockboxVault -Exe $Lockbox -Vault $vault -Unlocked $open -TimeoutSeconds 300
    } catch {
        # Build servers (MSBuild nodes, the C# compiler server) can keep
        # files open after the work ends. Note it: the tray will meet this.
        Write-Log "cycle ${cycle}: still in use 5 minutes after the work ended; stopping .NET build servers"
        Add-Content -Path $csv -Value "$(Get-Date -Format s),$cycle,build servers held files,,,"
        dotnet build-server shutdown | Out-Null
        $stderr = Close-LockboxVault -Exe $Lockbox -Vault $vault -Unlocked $open -TimeoutSeconds 300
    }
    $waited = [math]::Round($sw.Elapsed.TotalSeconds)
    $workResult = 'done'
    if ($job.State -eq 'Running') { $null = Wait-Job $job -Timeout 300 }
    try { $lines = Receive-Job $job -ErrorAction Stop; Write-Log "cycle ${cycle}: $($lines -join '; ')" }
    catch { $workResult = 'stopped by the lock'; Write-Log "cycle ${cycle}: work ended: $_" }
    Remove-Job $job -Force
    $problems = Find-MountProblems $stderr
    if ($problems) { $trouble += "cycle ${cycle}: the mount reported: $($problems -join ' | ')" }

    $v = Invoke-Lockbox -Exe $Lockbox -Arguments @('verify', $vault) -InputText "$Password`n"
    $verify = if ($v.ExitCode -eq 0) { 'ok' } else { 'FAILED' }
    if ($v.ExitCode -ne 0) { $trouble += "cycle ${cycle}: lockbox verify failed: $($v.StdOut) $($v.StdErr)" }
    $trouble += Find-SystemTrouble
    Add-Content -Path $csv -Value "$(Get-Date $cycleStart -Format s),$cycle,$workResult,$waited,$verify,$($trouble.Count)"
    Write-Log "cycle ${cycle}: verify $verify, lock waited ${waited}s"
    if ($trouble) { break }
}

if ($trouble) {
    Write-Log "SOAK FAILED after $cycle cycles:"
    $trouble | ForEach-Object { Write-Log "  $_" }
    exit 1
}
Write-Log "soak passed: $cycle cycles, no verify failures, no blue screens or driver errors"
