<#
.SYNOPSIS
Milestone 6 load test: git and cargo work inside an open vault, compared with
the same work in a plain folder, then lock, verify and extract.

.DESCRIPTION
1. Locks an empty-ish folder into a vault and opens it again at its folder
   path with `lockbox unlock` (in the background), or on -Drive.
2. Runs the same workload in a plain folder and in the open vault:
   - `git clone` of a mid-sized public repository (full history), `git fsck`;
   - checkout loops between tags with `git status`;
   - a branch with new commits rebased onto another tag;
   - `git gc`, then `git fsck` again;
   - with -Source: `git clone --no-local` of this repository, `cargo build`
     of the command-line tool (build scripts and the tool run from inside
     the vault), `cargo test -p lockbox-core`.
3. Compares the results (commit, index, clean status, tool output) and the
   time each step took on both sides.
4. Records a manifest (path and SHA-256 of every file) of the vault folder,
   closes it with `lockbox lock`, runs `lockbox verify`, extracts it with
   `lockbox unlock --extract`, and checks the extracted folder matches the
   manifest exactly.

Fails on any difference, any problem the mount reported, or any lockbox
error. Writes a timing table to the console and, in GitHub Actions, to the
job summary.

Used by CI (the "Heavy load" job) and by docs/load-test.md on JohnMark's PC.

.EXAMPLE
pwsh tools/load-test.ps1 -Lockbox target\release\lockbox.exe -Work D:\lbload -Source .
#>
param(
    [Parameter(Mandatory)] [string]$Lockbox,
    [Parameter(Mandatory)] [string]$Work,
    [string]$GitRepo = 'https://github.com/BurntSushi/ripgrep.git',
    # A local clone of Lockbox to build inside the vault; skipped if empty.
    [string]$Source = '',
    [int]$Loops = 5,
    # Keep the work folder afterwards (it's removed on success otherwise).
    [switch]$Keep,
    # Open the vault on this drive letter (like V:) instead of at its folder.
    [string]$Drive = ''
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\lockbox-test-helpers.ps1"

$Lockbox = (Resolve-Path $Lockbox).ProviderPath
if ($Source) { $Source = (Resolve-Path $Source).ProviderPath }
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Work = (Resolve-Path $Work).ProviderPath
$password = 'load test password'
Initialize-LockboxConfig (Join-Path $Work 'config')
$env:GIT_TERMINAL_PROMPT = '0'
# Commits made by the workload need a name, whoever runs it.
$env:GIT_AUTHOR_NAME = 'Lockbox load test'; $env:GIT_COMMITTER_NAME = 'Lockbox load test'
$env:GIT_AUTHOR_EMAIL = 'load@test.invalid'; $env:GIT_COMMITTER_EMAIL = 'load@test.invalid'

$timings = [System.Collections.Generic.List[object]]::new()

function Invoke-Native([string]$What, [scriptblock]$Block) {
    & $Block | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "$What failed with exit code $LASTEXITCODE" }
}

function Measure-Step([string]$Side, [string]$Step, [scriptblock]$Block) {
    Write-Host "[$Side] $Step"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $Block | Out-Host
    $sw.Stop()
    $timings.Add([pscustomobject]@{ Side = $Side; Step = $Step; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
}

# The workload. Returns what must match between the two sides.
function Invoke-Workload([string]$Side, [string]$Dir) {
    Push-Location $Dir
    try {
        $result = [ordered]@{}
        # Symbolic links as plain files on both sides: a vault can't keep
        # them (docs/STATUS.md), and git falls back to this by itself there.
        Measure-Step $Side 'git clone' { Invoke-Native 'git clone' { git clone --quiet --config core.symlinks=false $GitRepo repo } }
        Set-Location repo
        Measure-Step $Side 'git fsck' { Invoke-Native 'git fsck' { git fsck --full --no-progress } }
        $tags = @(git tag --sort=-creatordate | Select-Object -First 6)
        if ($tags.Count -lt 3) { throw "the test repository needs at least 3 tags" }
        $main = (git rev-parse --abbrev-ref HEAD).Trim()
        Measure-Step $Side "checkout loops ($Loops)" {
            for ($i = 0; $i -lt $Loops; $i++) {
                foreach ($t in $tags) {
                    Invoke-Native 'git checkout' { git checkout --quiet $t }
                    Invoke-Native 'git status' { git status --porcelain }
                }
                Invoke-Native 'git checkout' { git checkout --quiet $main }
            }
        }
        Measure-Step $Side 'commits and rebase' {
            Invoke-Native 'git checkout -b' { git checkout --quiet -b load-test $tags[-1] }
            for ($i = 0; $i -lt 8; $i++) {
                Set-Content -Path "load-$i.txt" -Value ("line $i`n" * 2000)
                Invoke-Native 'git add' { git add "load-$i.txt" }
                Invoke-Native 'git commit' { git commit --quiet --date '2026-01-01T00:00:00Z' -m "load test $i" }
            }
            $env:GIT_COMMITTER_DATE = '2026-01-01T00:00:00Z'
            Invoke-Native 'git rebase' { git rebase --quiet $tags[1] }
            Remove-Item Env:GIT_COMMITTER_DATE
            $result['rebased'] = (git rev-parse HEAD).Trim()
            Invoke-Native 'git checkout' { git checkout --quiet $main }
        }
        Measure-Step $Side 'git gc and fsck' {
            Invoke-Native 'git gc' { git gc --quiet }
            Invoke-Native 'git fsck' { git fsck --full --no-progress }
        }
        $result['head'] = (git rev-parse HEAD).Trim()
        $result['index'] = (git ls-files -s | Out-String)
        $result['status'] = (git status --porcelain | Out-String)
        # Every file outside .git with its length, as listed by Windows.
        $here = (Get-Location).ProviderPath.TrimEnd('\\')
        $result['tree'] = (Get-ChildItem -Recurse -File -Force | Where-Object { $_.FullName -notmatch '\\\.git\\' } |
            ForEach-Object { "$($_.FullName.Substring($here.Length + 1)) $($_.Length)" } | Sort-Object | Out-String)
        Set-Location ..

        if ($Source) {
            Measure-Step $Side 'git clone lockbox' { Invoke-Native 'git clone lockbox' { git clone --quiet --no-local $Source lockbox-copy } }
            Set-Location lockbox-copy
            $env:CARGO_TARGET_DIR = Join-Path (Get-Location) 'target'
            try {
                Measure-Step $Side 'cargo build -p lockbox-cli' { Invoke-Native 'cargo build' { cargo build --quiet --locked -p lockbox-cli } }
                $result['built tool'] = (& .\target\debug\lockbox.exe --version | Out-String)
                if ($LASTEXITCODE -ne 0) { throw 'the tool built in the vault failed to run' }
                Measure-Step $Side 'cargo test -p lockbox-core' { Invoke-Native 'cargo test' { cargo test --quiet --locked -p lockbox-core } }
            } finally {
                Remove-Item Env:CARGO_TARGET_DIR
            }
            Set-Location ..
        }
        $result
    } finally {
        Pop-Location
    }
}

# 1. A vault, open at its folder's path (or on -Drive).
$folder = Join-Path $Work 'Vaulted'
$vault = "$folder.lockbox"
$plain = Join-Path $Work 'Plain'
foreach ($p in @($folder, $vault, $plain)) {
    if (Test-Path $p) { throw "$p is in the way; use an empty -Work folder" }
}
New-Item -ItemType Directory -Path $folder, $plain | Out-Null
Set-Content -Path (Join-Path $folder 'seed.txt') -Value 'locked before the load test'
$r = Invoke-Lockbox -Exe $Lockbox -Arguments @('lock', $folder, '--recovery-key-out', (Join-Path $Work 'recovery.txt')) -InputText "$password`n$password`n"
Assert-LockboxOk $r 'lock'
if ($Drive) {
    $Drive = $Drive.TrimEnd('\').ToUpperInvariant()
    $open = Start-LockboxUnlock -Exe $Lockbox -Vault $vault -Password $password -Extra @('--drive', $Drive)
    $inVault = "$Drive\"
    if (-not $open.MountPoint.StartsWith($Drive)) { throw "the vault opened at $($open.MountPoint), not $Drive" }
} else {
    $open = Start-LockboxUnlock -Exe $Lockbox -Vault $vault -Password $password -Extra @('--at-folder')
    $inVault = $folder
    if ($open.MountPoint -ne $folder) { throw "the vault opened at $($open.MountPoint), not $folder" }
}

# 2. The same work on both sides.
$closed = $false
try {
    $plainResult = Invoke-Workload 'plain' $plain
    $vaultResult = Invoke-Workload 'vault' $inVault

    # 3. Same results.
    foreach ($k in $plainResult.Keys) {
        if ($plainResult[$k] -ne $vaultResult[$k]) {
            $p = @("$($plainResult[$k])" -split "`r?`n")
            $v = @("$($vaultResult[$k])" -split "`r?`n")
            $diff = Compare-Object $p $v | Select-Object -First 40 |
                ForEach-Object { "$(if ($_.SideIndicator -eq '<=') { 'plain' } else { 'vault' }): $($_.InputObject)" }
            Write-Host "'$k' differs between the plain folder and the vault:"
            $diff | ForEach-Object { Write-Host "  $_" }
            throw "'$k' differs between the plain folder and the vault (listed above)"
        }
    }
    Write-Host 'The plain folder and the vault gave the same results.'

    # 4. Manifest, lock, verify, extract, compare.
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $manifest = Get-TreeManifest $inVault
    $timings.Add([pscustomobject]@{ Side = 'vault'; Step = "hash every file ($(@($manifest).Count) entries)"; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
    $sw.Restart()
    $stderr = Close-LockboxVault -Exe $Lockbox -Vault $vault -Unlocked $open
    $closed = $true
    $timings.Add([pscustomobject]@{ Side = 'vault'; Step = 'lockbox lock (close)'; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
    $problems = Find-MountProblems $stderr
    if ($problems) { throw "the mount reported problems:`n$($problems -join "`n")" }
    if ($stderr.Trim()) { Write-Host "lockbox unlock said:`n$stderr" }
} finally {
    if (-not $closed) {
        # Close it anyway and say what the mount reported: when the workload
        # fails, the mount's own complaint is usually the cause (a file it
        # couldn't save), and it would otherwise be thrown away with it.
        try {
            $late = Close-LockboxVault -Exe $Lockbox -Vault $vault -Unlocked $open -TimeoutSeconds 60
            $lateProblems = Find-MountProblems $late
            if ($lateProblems) {
                Write-Host "the mount reported problems before the failure above:"
                $lateProblems | ForEach-Object { Write-Host "  $_" }
            }
        }
        catch { Write-Host "closing after a failure: $_"; if (-not $open.Process.HasExited) { $open.Process.Kill() } }
    }
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
Assert-LockboxOk (Invoke-Lockbox -Exe $Lockbox -Arguments @('verify', $vault) -InputText "$password`n") 'verify'
$timings.Add([pscustomobject]@{ Side = 'vault'; Step = 'lockbox verify'; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
$sw.Restart()
Assert-LockboxOk (Invoke-Lockbox -Exe $Lockbox -Arguments @('unlock', '--extract', $vault) -InputText "$password`n") 'unlock --extract'
$timings.Add([pscustomobject]@{ Side = 'vault'; Step = 'lockbox unlock --extract'; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
$extracted = Get-TreeManifest $folder
$diff = Compare-Manifest $manifest $extracted
if ($diff) { throw "the extracted folder differs from what the vault showed:`n$diff" }
if (Test-Path $vault) { throw 'the vault is still there after extract' }
Write-Host "Extracted folder matches the vault exactly ($(@($manifest).Count) entries)."

# Timing table.
$table = $timings | Group-Object Step | ForEach-Object {
    $p = $_.Group | Where-Object Side -eq 'plain' | Select-Object -First 1
    $v = $_.Group | Where-Object Side -eq 'vault' | Select-Object -First 1
    [pscustomobject]@{
        Step  = $_.Name
        Plain = if ($p) { $p.Seconds } else { '' }
        Vault = if ($v) { $v.Seconds } else { '' }
        Ratio = if ($p -and $v -and $p.Seconds -gt 0) { [math]::Round($v.Seconds / $p.Seconds, 1) } else { '' }
    }
}
$table | Format-Table -AutoSize | Out-String | Write-Host
if ($env:GITHUB_STEP_SUMMARY) {
    $md = @('### Load test: seconds per step', '', '| Step | Plain | Vault | Vault / plain |', '|---|---:|---:|---:|')
    $md += $table | ForEach-Object { "| $($_.Step) | $($_.Plain) | $($_.Vault) | $($_.Ratio) |" }
    Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value ($md -join "`n")
}

if (-not $Keep) { Remove-Item -Recurse -Force $Work }
Write-Host 'Load test passed.'
