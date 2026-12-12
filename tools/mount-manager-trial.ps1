<#
.SYNOPSIS
A trial for milestone 7: do programs that ask Windows for a file's full
path (GetFinalPathNameByHandle: git, cargo, Python, Node) work on an open
vault, with and without Windows' Mount Manager?

.DESCRIPTION
Opens one small vault five ways: on a drive letter and at its folder, each
the normal way and through the Mount Manager (LOCKBOX_MOUNT_MANAGER, which
needs administrator rights), and the folder once more with the folder made
first. Each time it asks Windows for a file's full path, clones a local
repository and a public one with git, and writes a row to a table.
Reports only: it fails only if it can't run at all.

.EXAMPLE
pwsh tools/mount-manager-trial.ps1 -Lockbox target\release\lockbox.exe -Work D:\mmtrial
#>
param(
    [Parameter(Mandatory)] [string]$Lockbox,
    [Parameter(Mandatory)] [string]$Work,
    [string]$GitRepo = 'https://github.com/BurntSushi/ripgrep.git'
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\lockbox-test-helpers.ps1"

$Lockbox = (Resolve-Path $Lockbox).ProviderPath
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Work = (Resolve-Path $Work).ProviderPath
$password = 'mount manager trial'
Initialize-LockboxConfig (Join-Path $Work 'config')
$env:GIT_TERMINAL_PROMPT = '0'
$env:GIT_AUTHOR_NAME = 'Lockbox trial'; $env:GIT_COMMITTER_NAME = 'Lockbox trial'
$env:GIT_AUTHOR_EMAIL = 'trial@test.invalid'; $env:GIT_COMMITTER_EMAIL = 'trial@test.invalid'

# A small local repository to clone.
$local = Join-Path $Work 'local-repo'
git init --quiet $local
Set-Content -Path (Join-Path $local 'a.txt') -Value 'a'
git -C $local add a.txt
git -C $local commit --quiet -m one
if ($LASTEXITCODE -ne 0) { throw 'making the local repository failed' }

$folder = Join-Path $Work 'Trial'
$vault = "$folder.lockbox"
New-Item -ItemType Directory -Path $folder | Out-Null
Set-Content -Path (Join-Path $folder 'seed.txt') -Value 'seed'
Assert-LockboxOk (Invoke-Lockbox -Exe $Lockbox -Arguments @('lock', $folder, '--recovery-key-out', (Join-Path $Work 'recovery.txt')) -InputText "$password`n$password`n") 'lock'

function Test-Step([string]$What, [scriptblock]$Block) {
    $global:LASTEXITCODE = 0
    try {
        $out = & $Block 2>&1 | Out-String
        if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { return "failed: $($out.Trim() -replace '\s+', ' ')" }
        return 'ok'
    } catch {
        return "failed: $($_.Exception.Message -replace '\s+', ' ')"
    }
}

$rows = [System.Collections.Generic.List[object]]::new()
$ways = @(
    @{ Name = 'drive'; Trial = $null; Extra = @('--drive', 'M:') },
    @{ Name = 'drive, Mount Manager'; Trial = '1'; Extra = @('--drive', 'M:') },
    @{ Name = 'folder'; Trial = $null; Extra = @('--at-folder') },
    @{ Name = 'folder, Mount Manager'; Trial = '1'; Extra = @('--at-folder') },
    @{ Name = 'folder made first, Mount Manager'; Trial = 'mkdir'; Extra = @('--at-folder') }
)
foreach ($way in $ways) {
    Write-Host "== $($way.Name)"
    $env:LOCKBOX_MOUNT_MANAGER = $way.Trial
    $row = [ordered]@{ Way = $way.Name; Opened = ''; FullPath = ''; LocalClone = ''; PublicClone = '' }
    $open = $null
    try {
        $open = Start-LockboxUnlock -Exe $Lockbox -Vault $vault -Password $password -Extra $way.Extra
        $row.Opened = "ok at $($open.MountPoint)"
        $root = $open.MountPoint.TrimEnd('\') + '\'
        $seed = Join-Path $root 'seed.txt'
        $row.FullPath = Test-Step 'full path' {
            python -c "import nt, sys; print(nt._getfinalpathname(sys.argv[1]))" $seed
        }
        if ($row.FullPath -eq 'ok') {
            $row.FullPath = 'ok: ' + (python -c "import nt, sys; print(nt._getfinalpathname(sys.argv[1]))" $seed)
        }
        $n = $rows.Count
        $row.LocalClone = Test-Step 'local clone' { git clone --quiet --no-local $local (Join-Path $root "local$n") }
        $row.PublicClone = Test-Step 'public clone' { git clone --quiet --depth 1 $GitRepo (Join-Path $root "public$n") }
    } catch {
        $row.Opened = "failed: $($_.Exception.Message -replace '\s+', ' ')"
    } finally {
        if ($open) {
            try { $null = Close-LockboxVault -Exe $Lockbox -Vault $vault -Unlocked $open }
            catch { Write-Host "closing failed: $($_.Exception.Message)" }
        }
        $env:LOCKBOX_MOUNT_MANAGER = $null
        # The Mount Manager may leave the empty folder behind.
        if ((Test-Path $folder) -and -not (Get-ChildItem -Force $folder -ErrorAction SilentlyContinue)) {
            Remove-Item -Force $folder -ErrorAction SilentlyContinue
        }
    }
    $rows.Add([pscustomobject]$row)
    Write-Host ($row | Out-String)
}

$v = Invoke-Lockbox -Exe $Lockbox -Arguments @('verify', $vault) -InputText "$password`n"
Write-Host $v.StdOut $v.StdErr

$lines = @('### Mount Manager trial (report only)', '', '| Way | Opened | Full path of a file | git clone (local) | git clone (public) |', '| --- | --- | --- | --- | --- |')
$lines += $rows | ForEach-Object { "| $($_.Way) | $($_.Opened) | $($_.FullPath) | $($_.LocalClone) | $($_.PublicClone) |" -replace '\r?\n', ' ' }
$lines += '', "verify after the trial: exit $($v.ExitCode)"
$table = $lines -join "`n"
Write-Host $table
if ($env:GITHUB_STEP_SUMMARY) { Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $table }
