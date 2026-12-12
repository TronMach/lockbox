# Installs Lockbox from its setup, checks the install works, updates it and
# uninstalls it (CI's "Installer" job; PowerShell 7).
#
#   pwsh -File tools/test-install.ps1 [-Setup target\installer\Lockbox-Setup-0.1.0.exe]
#
# It installs into, and uninstalls from, the account running it, and may
# install WinFsp: meant for a throwaway machine. It refuses to run outside CI
# unless given -Force.
param(
    [string]$Setup,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\lockbox-test-helpers.ps1"

if (-not $env:CI -and -not $Force) {
    throw 'This installs and uninstalls Lockbox for this account; run it on a test machine with -Force'
}
$root = Split-Path $PSScriptRoot -Parent
if (-not $Setup) {
    $Setup = Get-ChildItem (Join-Path $root 'target\installer\Lockbox-Setup-*.exe') |
        Sort-Object LastWriteTime | Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $Setup -or -not (Test-Path $Setup)) { throw 'No setup to test; run tools/package.ps1 first' }

$AppId = '{6F0B2D47-3C1E-4F7A-9B2E-5D8C4A1E7B93}_is1'
$UninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$AppId"
$Classes = 'HKCU:\Software\Classes\Directory\shell'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$Shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'Lockbox.lnk'
$logs = Join-Path $root 'target\installer\logs'
New-Item -ItemType Directory -Force -Path $logs | Out-Null
$work = Join-Path ([System.IO.Path]::GetTempPath()) "lockbox-install-test-$PID"
New-Item -ItemType Directory -Force -Path $work | Out-Null
Initialize-LockboxConfig (Join-Path $work 'config')

function Step([string]$What) { Write-Host "== $What" }
function Check([bool]$Ok, [string]$What) {
    if (-not $Ok) { throw "check failed: $What" }
    Write-Host "ok: $What"
}

function Invoke-Setup([string]$Tasks, [string]$Log) {
    $p = Start-Process -FilePath $Setup -PassThru -Wait -ArgumentList @(
        '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/TASKS=`"$Tasks`"", "/LOG=`"$(Join-Path $logs $Log)`"")
    $p.ExitCode
}

function Get-RegValue([string]$Key, [string]$Name) {
    $item = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    if ($Name -eq '(default)') { return $item.'(default)' }
    $prop = $item.PSObject.Properties[$Name]
    if ($prop) { $prop.Value } else { $null }
}

function Get-WinFspVersion {
    $dir = Get-RegValue 'HKLM:\SOFTWARE\WOW6432Node\WinFsp' 'InstallDir'
    if (-not $dir) { return $null }
    $dll = Join-Path $dir 'bin\winfsp-x64.dll'
    if (-not (Test-Path $dll)) { return $null }
    # FileVersion reads like "2.2.26323.ada6de1"; the numeric parts are separate.
    $v = (Get-Item $dll).VersionInfo
    [version]::new($v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
}

Add-Type -Namespace LockboxTest -Name Win -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
public static extern System.IntPtr FindWindowW(string cls, string title);
'@
function Wait-Window([string]$Title, [int]$Seconds = 60) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        # [NullString]::Value: a plain $null would reach Windows as "" (no class named "").
        if ([LockboxTest.Win]::FindWindowW([NullString]::Value, $Title) -ne [IntPtr]::Zero) { return $true }
        Start-Sleep -Milliseconds 250
    }
    $false
}

$tray = $null
try {
    Step 'Before'
    $winfspBefore = Get-WinFspVersion
    Write-Host "WinFsp before installing: $(if ($winfspBefore) { $winfspBefore } else { 'not installed' })"

    Step 'Install (menu and startup)'
    $code = Invoke-Setup 'menu,startup' 'install.log'
    Check ($code -eq 0) "setup exited with 0 (got $code)"
    $app = (Get-RegValue $UninstallKey 'InstallLocation').TrimEnd('\')
    Check ($app -eq (Join-Path $env:LOCALAPPDATA 'Programs\Lockbox')) "installed for this account only ($app)"
    $lockbox = Join-Path $app 'lockbox.exe'
    $trayExe = Join-Path $app 'lockbox-tray.exe'
    foreach ($f in $lockbox, $trayExe, (Join-Path $app 'LICENSE.txt')) {
        Check (Test-Path $f) "$([System.IO.Path]::GetFileName($f)) installed"
    }
    Check (-not (Test-Path (Join-Path $app 'winfsp-x64.dll'))) "WinFsp's DLL isn't copied beside Lockbox"
    Check (Test-Path $Shortcut) 'Start menu shortcut'
    $winfsp = Get-WinFspVersion
    Check ($null -ne $winfsp -and $winfsp -ge [version]'2.1') "WinFsp 2.1 or later installed ($winfsp)"

    $status = (& $lockbox menu status | Out-String).Trim()
    Check ($status.StartsWith('on: ')) "lockbox menu status: $status"
    Check ((Get-RegValue "$Classes\Lockbox.Lock" '(default)') -eq 'Lock with Lockbox') 'Lock label'
    Check ((Get-RegValue "$Classes\Lockbox.Lock\command" '(default)') -eq "`"$lockbox`" lock --wait-at-end `"%V`"") 'Lock command'
    Check ((Get-RegValue "$Classes\Lockbox.Unlock\command" '(default)') -eq "`"$trayExe`" --unlock `"%V`"") 'Unlock command'
    Check ((Get-RegValue "$Classes\Lockbox.Unlock" 'AppliesTo') -eq 'System.ItemName:~>".lockbox"') 'Unlock only on vaults'
    Check ((Get-RegValue $RunKey 'Lockbox') -eq "`"$trayExe`"") 'tray starts at sign-in'

    Step 'Lock and open a vault with the installed programs and WinFsp'
    $folder = Join-Path $work 'Taxes'
    New-Item -ItemType Directory -Path $folder | Out-Null
    Set-Content -Path (Join-Path $folder 'return.txt') -Value 'owed nothing' -NoNewline
    $r = Invoke-Lockbox -Exe $lockbox -Arguments @('lock', $folder, '--recovery-key-out', (Join-Path $work 'key.txt')) `
        -InputText "TestPassword-1`nTestPassword-1`n"
    Assert-LockboxOk $r 'lock'
    $vault = "$folder.lockbox"
    Check (Test-Path (Join-Path $vault 'vault.lockbox')) 'vault made'
    $open = Start-LockboxUnlock -Exe $lockbox -Vault $vault -Password 'TestPassword-1'
    $text = Get-Content -Raw (Join-Path $open.MountPoint 'return.txt')
    Check ($text -eq 'owed nothing') "file read back on $($open.MountPoint)"
    $null = Close-LockboxVault -Exe $lockbox -Vault $vault -Unlocked $open
    Check (-not (Test-Path $folder)) 'locked again'

    Step 'Unlock with Lockbox (the menu command) asks the running tray'
    $tray = Start-Process -FilePath $trayExe -PassThru
    Start-Sleep -Seconds 3
    Check (-not $tray.HasExited) 'tray running'
    $again = Start-Process -FilePath $trayExe -ArgumentList @('--unlock', "`"$vault`"") -PassThru
    Check ($again.WaitForExit(30000)) 'the second copy handed over and ended'
    Check ($again.ExitCode -eq 0) "it exited with 0 (got $($again.ExitCode))"
    Check (Wait-Window 'Unlock Taxes') "the tray's password window opened"
    Check (-not $tray.HasExited) 'still one tray'

    Step "Setup refuses while the tray runs"
    $code = Invoke-Setup 'menu,startup' 'install-while-running.log'
    Check ($code -ne 0) "setup stopped (exit $code)"
    Stop-Process -Id $tray.Id
    $tray.WaitForExit()
    $tray = $null

    Step 'Update over it, without starting at sign-in'
    $code = Invoke-Setup 'menu' 'update.log'
    Check ($code -eq 0) "setup exited with 0 (got $code)"
    Check ($null -eq (Get-RegValue $RunKey 'Lockbox')) 'no longer starts at sign-in'
    Check ((& $lockbox menu status | Out-String).Trim().StartsWith('on: ')) 'menu still there'

    Step 'Uninstall'
    $uninstaller = (Get-RegValue $UninstallKey 'UninstallString').Trim('"')
    $p = Start-Process -FilePath $uninstaller -PassThru -Wait -ArgumentList @(
        '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$(Join-Path $logs 'uninstall.log')`"")
    Check ($p.ExitCode -eq 0) "uninstaller exited with 0 (got $($p.ExitCode))"
    # The uninstaller runs a copy of itself from the temp folder, which
    # removes the program folder after the first one ends.
    $deadline = (Get-Date).AddSeconds(60)
    while ((Test-Path $app) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    Check (-not (Test-Path $app)) 'program folder removed'
    Check (-not (Test-Path "$Classes\Lockbox.Lock")) 'Lock menu removed'
    Check (-not (Test-Path "$Classes\Lockbox.Unlock")) 'Unlock menu removed'
    Check ($null -eq (Get-RegValue $RunKey 'Lockbox')) 'Run value removed'
    Check (-not (Test-Path $Shortcut)) 'Start menu shortcut removed'
    Check ($null -eq (Get-RegValue $UninstallKey 'InstallLocation')) 'gone from installed apps'
    Check ($null -ne (Get-WinFspVersion)) 'WinFsp stays'
    Check (Test-Path (Join-Path $vault 'vault.lockbox')) 'the vault stays'
    Write-Host 'Installer test passed.'
} finally {
    if ($tray -and -not $tray.HasExited) { Stop-Process -Id $tray.Id -ErrorAction SilentlyContinue }
}
