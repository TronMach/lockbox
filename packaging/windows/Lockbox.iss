; Lockbox for Windows. Built by tools/package.ps1, which builds the release programs and passes:
;   /DAppVersion=0.1.0  /DBinDir=<folder with lockbox.exe and lockbox-tray.exe>
;   /DWinFspMsi=<WinFsp's own installer, checked against its SHA-256>  /O<output folder>
;
; Installs for the person running it, without administrator rights, into %LOCALAPPDATA%\Programs\Lockbox.
; WinFsp, which opens vaults as drives, installs for the whole computer, so when it's missing (or older than 2.1)
; Setup runs WinFsp's own installer, which asks for an administrator once.
; Two choices, both on by default: "Lock with Lockbox" on files' and folders' right-click menu and "Unlock with Lockbox" on vaults'
; (`lockbox menu add`), and starting the tray at sign-in (HKCU Run value "Lockbox", the same one the tray's
; "Start when I sign in" sets).
; Uninstalling removes the programs, the menu and the Run value. WinFsp, the vaults, the vault list and the
; settings in %APPDATA%\Lockbox stay.
; On Windows 11 the menu also goes on the first right-click menu, not only under Show more options, when the build
; has Lockbox's sparse package (/DMenuMsix and /DMenuCer, which tools/package.ps1 passes when the Windows SDK is
; there): Setup copies lockbox-menu.msix, its certificate and menu.ps1 beside lockbox_menu.dll and runs
; `menu.ps1 -Action Add`, which registers the package for this person. The first time, Windows needs the package's
; certificate in the computer's Trusted People, so Setup runs `menu.ps1 -Action Trust` as an administrator (one
; permission prompt); if that's declined the classic menu still works. Updates from the tray never ask: they add
; the package only when the certificate is already trusted. Uninstalling removes the package (the certificate,
; which can't sign anything else, stays).
; Unattended: /VERYSILENT /SUPPRESSMSGBOXES /NORESTART, with /TASKS="menu,startup" (or fewer) to choose.
; The tray's "Update now" runs a downloaded setup with /FROMTRAY=1 /TRAY=<its lockbox-tray.exe>: Setup waits for
; that tray to exit, leaves the right-click menu and "Start when I sign in" as they are, and starts the new tray
; when it's done, or the old one again if it stops early.

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef BinDir
  #error Pass /DBinDir=<folder with lockbox.exe and lockbox-tray.exe> (tools/package.ps1 does).
#endif
#ifndef WinFspMsi
  #error Pass /DWinFspMsi=<path to WinFsp's .msi> (tools/package.ps1 does).
#endif

[Setup]
; Never change the AppId: it's how a newer setup finds and updates an existing install.
AppId={{6F0B2D47-3C1E-4F7A-9B2E-5D8C4A1E7B93}
AppName=Lockbox
AppVerName=Lockbox {#AppVersion}
AppVersion={#AppVersion}
AppPublisher=Lockbox
AppComments=Locks folders into encrypted vaults.
VersionInfoProductName=Lockbox
VersionInfoVersion={#AppVersion}
VersionInfoProductVersion={#AppVersion}
DefaultDirName={autopf}\Lockbox
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=Lockbox-Setup-{#AppVersion}
UninstallDisplayIcon={app}\lockbox-tray.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Open vaults are served by running lockbox.exe programs: closing them by force could lose what's being saved,
; so Setup asks the person to lock their vaults first instead (PrepareToInstall).
CloseApplications=no
RestartApplications=no

[Tasks]
Name: "menu"; Description: "Add ""Lock with Lockbox"" and ""Unlock with Lockbox"" to the right-click menu"
Name: "startup"; Description: "Start Lockbox when I sign in"

[Files]
Source: "{#BinDir}\lockbox.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\lockbox-tray.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\lockbox_menu.dll"; DestDir: "{app}"; Flags: ignoreversion
#ifdef MenuMsix
Source: "{#MenuMsix}"; DestDir: "{app}"; DestName: "lockbox-menu.msix"; Flags: ignoreversion
Source: "{#MenuCer}"; DestDir: "{app}"; DestName: "lockbox-menu.cer"; Flags: ignoreversion
Source: "menu.ps1"; DestDir: "{app}"; Flags: ignoreversion
#endif
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "{#WinFspMsi}"; DestName: "winfsp.msi"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\Lockbox"; Filename: "{app}\lockbox-tray.exe"; WorkingDir: "{app}"; Comment: "Lockbox: unlock and lock your vaults"

[Run]
Filename: "{app}\lockbox-tray.exe"; Description: "Start Lockbox now"; Flags: nowait postinstall skipifsilent
Filename: "{app}\lockbox-tray.exe"; Flags: nowait; Check: FromTray

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
const
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  RunName = 'Lockbox';
  LockVerb = 'Software\Classes\Directory\shell\Lockbox.Lock';
  UnlockVerb = 'Software\Classes\Directory\shell\Lockbox.Unlock';
  FileLockVerb = 'Software\Classes\*\shell\Lockbox.Lock';
  TrayMutex = 'Local\LockboxTray';
  // WinFsp 2.1, the version Lockbox's WinFsp bindings are built for.
  WinFspMinimum = $00020001;

var
  WinFspRestart: Boolean;
  Finished: Boolean;

{ Started by the tray's "Update now". }
function FromTray(): Boolean;
begin
  Result := ExpandConstant('{param:FROMTRAY|0}') = '1';
end;

{ The tray hands over: give it time to lock up and exit. }
function InitializeSetup(): Boolean;
var
  Waited: Integer;
begin
  Result := True;
  if FromTray() then begin
    Waited := 0;
    while CheckForMutexes(TrayMutex) and (Waited < 600) do begin
      Sleep(100);
      Waited := Waited + 1;
    end;
  end;
end;

{ If an update from the tray stopped before finishing, start the tray that was running. }
procedure DeinitializeSetup();
var
  Tray: String;
  Code: Integer;
begin
  if FromTray() and not Finished then begin
    Tray := ExpandConstant('{param:TRAY|}');
    if (Tray <> '') and FileExists(Tray) and not CheckForMutexes(TrayMutex) then
      Exec(Tray, '', '', SW_SHOWNORMAL, ewNoWait, Code);
  end;
end;

function WinFspDir(): String;
begin
  if not RegQueryStringValue(HKLM32, 'SOFTWARE\WinFsp', 'InstallDir', Result) then
    Result := '';
end;

{ True when WinFsp 2.1 or later is installed. }
function WinFspReady(): Boolean;
var
  Dir: String;
  MS, LS: Cardinal;
begin
  Result := False;
  Dir := WinFspDir();
  if Dir = '' then
    Exit;
  if GetVersionNumbers(AddBackslash(Dir) + 'bin\winfsp-x64.dll', MS, LS) then
    Result := MS >= WinFspMinimum;
end;

{ Asks `lockbox vaults list` (an earlier install's) whether any vault is open. }
function AnyVaultOpen(): Boolean;
var
  Exe, OutFile: String;
  Lines: TArrayOfString;
  I, Code: Integer;
begin
  Result := False;
  Exe := ExpandConstant('{app}\lockbox.exe');
  if not FileExists(Exe) then
    Exit;
  OutFile := ExpandConstant('{tmp}\vaults.txt');
  if not Exec(ExpandConstant('{cmd}'), '/C ""' + Exe + '" vaults list > "' + OutFile + '" 2>nul"', '',
      SW_HIDE, ewWaitUntilTerminated, Code) then
    Exit;
  if not LoadStringsFromFile(OutFile, Lines) then
    Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
    if Pos(#9 + 'open' + #9, Lines[I]) > 0 then
      Result := True;
end;

function OpenProblem(): String;
begin
  Result := '';
  if CheckForMutexes(TrayMutex) then
    Result := 'Lockbox is running. Lock your vaults, choose Exit on the shield''s menu in the notification area, ' +
      'then run this again.'
  else if AnyVaultOpen() then
    Result := 'A vault is open. Lock it first (lockbox lock <vault>, or close the window it opened in), ' +
      'then run this again.';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := OpenProblem();
end;

procedure InstallWinFsp();
var
  Msi, Params: String;
  Code: Integer;
begin
  if WinFspReady() then begin
    Log('WinFsp is already installed at ' + WinFspDir());
    Exit;
  end;
  WizardForm.StatusLabel.Caption := 'Installing WinFsp, which opens vaults as drives...';
  ExtractTemporaryFile('winfsp.msi');
  Msi := ExpandConstant('{tmp}\winfsp.msi');
  if WizardSilent() then
    Params := '/qn'
  else
    Params := '/passive';
  Params := '/i "' + Msi + '" ' + Params + ' /norestart /l*v "' + ExpandConstant('{tmp}\winfsp-install.log') + '"';
  { WinFsp installs for the whole computer: its installer asks for an administrator. }
  if not ShellExec('runas', 'msiexec.exe', Params, '', SW_SHOW, ewWaitUntilTerminated, Code) then
    Log(Format('WinFsp''s installer didn''t start (error %d)', [Code]))
  else
    Log(Format('WinFsp''s installer finished with %d', [Code]));
  if (Code = 3010) or (Code = 1641) then
    WinFspRestart := True;
  if not WinFspReady() then
    SuppressibleMsgBox('Lockbox is installed, but WinFsp isn''t, so vaults can''t open yet.' + #13#10#13#10 +
      'Run this setup again and allow WinFsp''s installer when Windows asks, or install WinFsp from winfsp.dev.',
      mbError, MB_OK, IDOK);
end;

function MenuScript(): String;
begin
  Result := ExpandConstant('{app}\menu.ps1');
end;

{ Runs menu.ps1 (Windows 11's first right-click menu) and logs what it printed. }
function RunMenuScript(Action: String; Elevated: Boolean): Integer;
var
  PowerShell, Params, OutFile: String;
  Lines: TArrayOfString;
  I, Code: Integer;
  Ok: Boolean;
begin
  Result := -1;
  if not FileExists(MenuScript()) then
    Exit;
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + MenuScript() + '" -Action ' + Action;
  if Elevated then
    Ok := ShellExec('runas', PowerShell, Params, '', SW_HIDE, ewWaitUntilTerminated, Code)
  else begin
    OutFile := ExpandConstant('{tmp}\menu-' + Action + '.txt');
    Ok := Exec(ExpandConstant('{cmd}'), '/C ""' + PowerShell + '" ' + Params + ' > "' + OutFile + '" 2>&1"', '',
      SW_HIDE, ewWaitUntilTerminated, Code);
    if Ok and LoadStringsFromFile(OutFile, Lines) then
      for I := 0 to GetArrayLength(Lines) - 1 do
        Log('menu.ps1: ' + Lines[I]);
  end;
  if Ok then
    Result := Code;
  Log(Format('menu.ps1 -Action %s finished with %d', [Action, Result]));
end;

{ Lock and Unlock on Windows 11's first menu. MayAsk allows the one administrator step the first install needs. }
procedure AddTopMenu(MayAsk: Boolean);
var
  Code: Integer;
begin
  if RunMenuScript('Add', False) <> 2 then
    Exit;
  if not MayAsk then begin
    Log('The menu package''s certificate isn''t trusted yet; an update from the tray doesn''t ask, so only the ' +
      'classic menu was refreshed');
    Exit;
  end;
  WizardForm.StatusLabel.Caption := 'Adding Lockbox to Windows 11''s right-click menu (Windows asks once)...';
  if RunMenuScript('Trust', True) = 0 then
    Code := RunMenuScript('Add', False)
  else
    Log('Trusting the menu package''s certificate was declined or failed; the classic menu still works');
end;

{ A running dllhost.exe may still hold the old menu DLL, which Windows won't let Setup replace but does let it
  rename: move it aside, and clear out ones from earlier updates that nothing holds any more. }
procedure MoveOldMenuDll();
var
  Dll: String;
  Found: TFindRec;
begin
  Dll := ExpandConstant('{app}\lockbox_menu.dll');
  if FindFirst(Dll + '.*.old', Found) then begin
    try
      repeat
        DeleteFile(ExpandConstant('{app}\') + Found.Name);
      until not FindNext(Found);
    finally
      FindClose(Found);
    end;
  end;
  if FileExists(Dll) and not DeleteFile(Dll) then
    if not RenameFile(Dll, Dll + '.' + GetDateTimeString('yyyymmddhhnnss', #0, #0) + '.old') then
      Log('Couldn''t move the old lockbox_menu.dll aside');
end;

procedure SetMenu();
var
  Code: Integer;
  Verb: String;
begin
  if WizardIsTaskSelected('menu') then
    Verb := 'add'
  else
    Verb := 'remove';
  if not Exec(ExpandConstant('{app}\lockbox.exe'), 'menu ' + Verb, '', SW_HIDE, ewWaitUntilTerminated, Code) or
      (Code <> 0) then
    Log(Format('lockbox menu %s failed (%d)', [Verb, Code]));
  if Verb = 'add' then
    AddTopMenu(True)
  else
    Code := RunMenuScript('Remove', False);
end;

{ An update from the tray keeps the menu on or off, but adds it again when it's on, so it gains what
  this version's menu has. }
procedure RefreshMenu();
var
  Code: Integer;
begin
  if RegKeyExists(HKCU, LockVerb) then
    if not Exec(ExpandConstant('{app}\lockbox.exe'), 'menu add', '', SW_HIDE, ewWaitUntilTerminated, Code) or
        (Code <> 0) then
      Log(Format('lockbox menu add failed (%d)', [Code]));
  if RegKeyExists(HKCU, LockVerb) then
    AddTopMenu(False);
end;

procedure SetStartup();
begin
  if WizardIsTaskSelected('startup') then
    RegWriteStringValue(HKCU, RunKey, RunName, '"' + ExpandConstant('{app}\lockbox-tray.exe') + '"')
  else
    RegDeleteValue(HKCU, RunKey, RunName);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    MoveOldMenuDll();
  if CurStep = ssPostInstall then begin
    { An update from the tray keeps the choices the person has made since installing. }
    if FromTray() then
      RefreshMenu()
    else begin
      SetMenu();
      SetStartup();
    end;
    InstallWinFsp();
  end;
  if CurStep = ssDone then
    Finished := True;
end;

function NeedRestart(): Boolean;
begin
  Result := WinFspRestart;
end;

function InitializeUninstall(): Boolean;
var
  Problem: String;
begin
  Result := True;
  if CheckForMutexes(TrayMutex) then
    Problem := 'Lockbox is running. Lock your vaults, choose Exit on the shield''s menu in the notification area, ' +
      'then uninstall again.';
  if Problem <> '' then begin
    SuppressibleMsgBox(Problem, mbError, MB_OK, IDOK);
    Result := False;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then begin
    Code := RunMenuScript('Remove', False);
    RegDeleteKeyIncludingSubkeys(HKCU, LockVerb);
    RegDeleteKeyIncludingSubkeys(HKCU, UnlockVerb);
    RegDeleteKeyIncludingSubkeys(HKCU, FileLockVerb);
    RegDeleteValue(HKCU, RunKey, RunName);
  end;
end;
