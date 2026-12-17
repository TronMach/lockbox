# Installs Lockbox from its setup, checks the install works, updates it and
# uninstalls it (CI's "Installer" job; PowerShell 7).
#
#   pwsh -File tools/test-install.ps1 [-Setup target\installer\Lockbox-Setup-0.2.0.exe]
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
# Files' menu: '*' is a real key name here, so always -LiteralPath.
$FileClasses = 'HKCU:\Software\Classes\*\shell'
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
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace LockboxTest {
    public static class Windows {
        delegate bool EnumProc(IntPtr hwnd, IntPtr lparam);
        [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc proc, IntPtr lparam);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr hwnd, StringBuilder text, int max);
        // The titles of a process's top-level windows, visible ones marked.
        public static List<string> Of(int pid) {
            var titles = new List<string>();
            EnumWindows((hwnd, _) => {
                uint owner;
                GetWindowThreadProcessId(hwnd, out owner);
                if (owner == (uint)pid) {
                    var text = new StringBuilder(256);
                    GetWindowTextW(hwnd, text, text.Capacity);
                    titles.Add((IsWindowVisible(hwnd) ? "visible: " : "hidden: ") + text);
                }
                return true;
            }, IntPtr.Zero);
            return titles;
        }
    }
}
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
    foreach ($f in $lockbox, $trayExe, (Join-Path $app 'lockbox_menu.dll'), (Join-Path $app 'LICENSE.txt')) {
        Check (Test-Path $f) "$([System.IO.Path]::GetFileName($f)) installed"
    }
    Check (-not (Test-Path (Join-Path $app 'winfsp-x64.dll'))) "WinFsp's DLL isn't copied beside Lockbox"
    Check (Test-Path $Shortcut) 'Start menu shortcut'
    $winfsp = Get-WinFspVersion
    Check ($null -ne $winfsp -and $winfsp -ge [version]'2.1') "WinFsp 2.1 or later installed ($winfsp)"

    $status = (& $lockbox menu status | Out-String).Trim()
    Check ($status.StartsWith('on: ')) "lockbox menu status: $status"
    Check ((Get-RegValue "$Classes\Lockbox.Lock" '(default)') -eq 'Lock with Lockbox') 'Lock label'
    Check ((Get-RegValue "$Classes\Lockbox.Lock\command" '(default)') -eq "`"$lockbox`" lock --windows `"%V`"") 'Lock command'
    Check ((Get-RegValue "$Classes\Lockbox.Unlock\command" '(default)') -eq "`"$trayExe`" --unlock `"%V`"") 'Unlock command'
    Check ((Get-RegValue "$Classes\Lockbox.Unlock" 'AppliesTo') -eq 'System.ItemName:~>".lockbox"') 'Unlock only on vaults'
    Check ((Get-RegValue "$FileClasses\Lockbox.Lock\command" '(default)') -eq "`"$lockbox`" lock --windows `"%1`"") 'Lock command for files'
    Check ((Get-RegValue $RunKey 'Lockbox') -eq "`"$trayExe`"") 'tray starts at sign-in'
    # Windows 11's first right-click menu (a sparse package): recorded, not checked, since a Windows Server runner
    # may not take packages, and Explorer's menu can't be opened here.
    $menuScript = Join-Path $app 'menu.ps1'
    $topMenu = $null
    if (Test-Path $menuScript) {
        $topMenu = (& powershell -NoProfile -ExecutionPolicy Bypass -File $menuScript -Action Status | Out-String).Trim()
        Write-Host "Windows 11's first menu (build $([Environment]::OSVersion.Version.Build)): $topMenu"
    } else {
        Write-Host "Windows 11's first menu: not in this build (no Windows SDK when it was packaged)"
    }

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

    Step "The tray updates itself from a release (a local copy of GitHub's)"
    # This setup, published as the next version on a local web server.
    $installed = [version]([System.IO.Path]::GetFileNameWithoutExtension($Setup) -replace '^Lockbox-Setup-', '')
    $newer = "$($installed.Major).$($installed.Minor).$($installed.Build + 1)"
    $serve = Join-Path $work 'serve'
    $rel = Join-Path $serve 'releases'
    $setupName = "Lockbox-Setup-$newer.exe"
    New-Item -ItemType Directory -Force -Path (Join-Path $rel "download\v$newer"), (Join-Path $rel 'latest\download') | Out-Null
    Copy-Item $Setup (Join-Path $rel "download\v$newer\$setupName")
    $sha = (Get-FileHash $Setup -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path (Join-Path $rel 'latest\download\latest.txt') -Encoding ascii -NoNewline `
        -Value "version=$newer`nsetup=$setupName`nsha256=$sha`n"
    $port = 8765
    $serverLog = Join-Path $work 'server.log'
    $server = Start-Process -FilePath python -PassThru -WindowStyle Hidden -RedirectStandardError $serverLog `
        -RedirectStandardOutput (Join-Path $work 'server-out.log') -ArgumentList @(
        '-m', 'http.server', "$port", '--bind', '127.0.0.1', '--directory', "`"$serve`"")
    try {
        # Turned off since installing: the update must leave it off.
        Remove-ItemProperty -Path $RunKey -Name 'Lockbox'
        # An older version's menu, without Lock on files: the update adds it.
        Remove-Item -LiteralPath "$FileClasses\Lockbox.Lock" -Recurse
        $updates = Join-Path $env:LOCALAPPDATA 'Lockbox\updates'
        Remove-Item -Recurse -Force $updates -ErrorAction SilentlyContinue
        $env:LOCKBOX_UPDATE_URL = "http://127.0.0.1:$port/releases"
        $tray = Start-Process -FilePath $trayExe -PassThru
        $env:LOCKBOX_UPDATE_URL = $null
        # It checks 5 seconds after starting, downloads, and with no vault
        # open starts the setup and exits.
        if (-not $tray.WaitForExit(180000)) {
            # What the tray is waiting on: its windows, what it fetched, what it saved.
            Write-Host "The tray's windows:"
            [LockboxTest.Windows]::Of($tray.Id) | ForEach-Object { Write-Host "  $_" }
            Write-Host 'Requests to the local releases:'
            if (Test-Path $serverLog) { Get-Content $serverLog | ForEach-Object { Write-Host "  $_" } }
            Write-Host 'The updates folder:'
            Get-ChildItem -Force $updates -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $($_.Name) $($_.Length)" }
            $list = Join-Path $env:APPDATA 'Lockbox'
            Get-ChildItem -Force $list -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and $_.Length -lt 16kb } |
                ForEach-Object { Write-Host "--- $($_.Name)"; Get-Content $_.FullName | ForEach-Object { Write-Host "  $_" } }
            Check $false 'the tray handed over to the setup and exited'
        }
        $old = $tray.Id
        $tray = $null
    } finally {
        # Stop serving before the new tray's own first check.
        Stop-Process -Id $server.Id -ErrorAction SilentlyContinue
    }
    $log = Join-Path $updates 'setup.log'
    $deadline = (Get-Date).AddSeconds(180)
    $new = $null
    while (-not $new -and (Get-Date) -lt $deadline) {
        $new = Get-Process lockbox-tray -ErrorAction SilentlyContinue | Where-Object Id -ne $old | Select-Object -First 1
        if (-not $new) { Start-Sleep -Seconds 1 }
    }
    if (Test-Path $log) { Copy-Item $log (Join-Path $logs 'update-from-tray.log') }
    Check (Test-Path (Join-Path $updates $setupName)) 'the setup was downloaded'
    Check ((Test-Path $log) -and ((Get-Content -Raw $log) -match 'Installation process succeeded')) 'the setup installed'
    Check ($null -ne $new) 'the new tray started'
    Check ($null -eq (Get-RegValue $RunKey 'Lockbox')) 'starting at sign-in stayed off'
    Check ((& $lockbox menu status | Out-String).Trim().StartsWith('on: ')) 'the right-click menu stayed'
    Check ($null -ne (Get-RegValue "$FileClasses\Lockbox.Lock\command" '(default)')) 'the update added Lock on files'
    Stop-Process -Id $new.Id
    $new.WaitForExit()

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
    Check (-not (Test-Path -LiteralPath "$FileClasses\Lockbox.Lock")) 'Lock menu for files removed'
    if ($topMenu -and $topMenu.StartsWith('on: ')) {
        $left = & powershell -NoProfile -Command 'Get-AppxPackage -Name Lockbox.Menu | ForEach-Object PackageFullName'
        Check (-not $left) "Windows 11's first menu removed"
    }
    Check ($null -eq (Get-RegValue $RunKey 'Lockbox')) 'Run value removed'
    Check (-not (Test-Path $Shortcut)) 'Start menu shortcut removed'
    Check ($null -eq (Get-RegValue $UninstallKey 'InstallLocation')) 'gone from installed apps'
    Check ($null -ne (Get-WinFspVersion)) 'WinFsp stays'
    Check (Test-Path (Join-Path $vault 'vault.lockbox')) 'the vault stays'
    Write-Host 'Installer test passed.'
} finally {
    if ($tray -and -not $tray.HasExited) { Stop-Process -Id $tray.Id -ErrorAction SilentlyContinue }
}
