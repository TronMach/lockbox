# Builds Lockbox's Windows installer: target\installer\Lockbox-Setup-<version>.exe.
#
#   powershell -File tools/package.ps1
#
# Builds lockbox.exe, lockbox-tray.exe and lockbox_menu.dll (release), packs
# and signs the sparse package that puts Lock and Unlock on Windows 11's first
# right-click menu (lockbox-menu.msix and its lockbox-menu.cer), downloads
# WinFsp's own installer (checked against the SHA-256 below) and runs Inno
# Setup 6 on packaging\windows\Lockbox.iss. Needs Rust, LLVM (LIBCLANG_PATH,
# as for any build) and Inno Setup 6 (https://jrsoftware.org/isdl.php, or
# `choco install innosetup`). Prints the installer's path.
#
# The package needs the Windows SDK's makeappx.exe and signtool.exe (GitHub's
# Windows runners have them). Without them the setup is built without it, and
# only the classic menu (under Show more options) is installed.
#
# Signing: Windows registers a package only when its signature's certificate
# is trusted, and Lockbox has no paid certificate. So each build makes a
# certificate of its own (subject "CN=Lockbox menu", the manifest's Publisher),
# signs the package, exports the public part as lockbox-menu.cer and deletes
# the private key: nothing else can ever be signed with it. Setup adds that
# .cer to the computer's Trusted People once (one Windows permission prompt).
param(
    # Use the release programs already in target\release.
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# WinFsp 2.2 (the version CI tests with), from its GitHub release.
$WinFspUrl = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi'
$WinFspSha256 = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'

$root = Split-Path $PSScriptRoot -Parent
$cargoToml = Get-Content (Join-Path $root 'Cargo.toml') -Raw
if ($cargoToml -notmatch '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"') {
    throw "can't find the workspace version in Cargo.toml"
}
$version = $Matches[1]

if (-not $NoBuild) {
    Push-Location $root
    try {
        cargo build --release --locked -p lockbox-cli -p lockbox-tray -p lockbox-menu
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    } finally { Pop-Location }
}
$bin = Join-Path $root 'target\release'
foreach ($exe in 'lockbox.exe', 'lockbox-tray.exe', 'lockbox_menu.dll') {
    if (-not (Test-Path (Join-Path $bin $exe))) { throw "$exe isn't in $bin" }
}

$out = Join-Path $root 'target\installer'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$msi = Join-Path $out ([System.IO.Path]::GetFileName($WinFspUrl))
if (-not (Test-Path $msi) -or (Get-FileHash $msi -Algorithm SHA256).Hash -ne $WinFspSha256) {
    Write-Host "Downloading $WinFspUrl"
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $WinFspUrl -OutFile $msi -UseBasicParsing
    $hash = (Get-FileHash $msi -Algorithm SHA256).Hash
    if ($hash -ne $WinFspSha256) {
        Remove-Item $msi
        throw "WinFsp's installer has SHA-256 $hash, not $WinFspSha256; not using it"
    }
}

# The sparse package for Windows 11's first right-click menu.
function Find-SdkTool([string]$Exe) {
    $found = Get-Command $Exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
    if ($found) { return $found }
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (-not (Test-Path $kits)) { return $null }
    Get-ChildItem $kits -Directory | Where-Object Name -match '^10\.' | Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName "x64\$Exe" } | Where-Object { Test-Path $_ } | Select-Object -First 1
}
$makeappx = Find-SdkTool 'makeappx.exe'
$signtool = Find-SdkTool 'signtool.exe'
$menuMsix = Join-Path $out 'lockbox-menu.msix'
$menuCer = Join-Path $out 'lockbox-menu.cer'
Remove-Item $menuMsix, $menuCer -ErrorAction SilentlyContinue
$menuArgs = @()
if (-not $makeappx -or -not $signtool) {
    Write-Warning ("The Windows SDK's makeappx.exe and signtool.exe weren't found, so this setup won't put " +
        'Lock and Unlock on Windows 11''s first right-click menu (only under Show more options).')
} else {
    $stage = Join-Path $out 'menu-package'
    Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $stage | Out-Null
    Copy-Item (Join-Path $root 'packaging\windows\menu\*') $stage
    & $makeappx pack /o /h SHA256 /nv /d $stage /p $menuMsix
    if ($LASTEXITCODE -ne 0) { throw "makeappx failed ($LASTEXITCODE)" }
    $cert = New-SelfSignedCertificate -Type Custom -Subject 'CN=Lockbox menu' -FriendlyName 'Lockbox menu' `
        -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(30) `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
    try {
        & $signtool sign /fd SHA256 /s My /sha1 $cert.Thumbprint $menuMsix
        if ($LASTEXITCODE -ne 0) { throw "signtool failed ($LASTEXITCODE)" }
        Export-Certificate -Cert $cert -FilePath $menuCer | Out-Null
    } finally {
        # The private key goes: this certificate can sign nothing else.
        Remove-Item -Path "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
    }
    $menuArgs = @("/DMenuMsix=$menuMsix", "/DMenuCer=$menuCer")
}

$iscc = @(
    (Get-Command iscc.exe -ErrorAction SilentlyContinue | ForEach-Object Source),
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 is not installed (https://jrsoftware.org/isdl.php)' }

& $iscc /Qp "/DAppVersion=$version" "/DBinDir=$bin" "/DWinFspMsi=$msi" @menuArgs "/O$out" `
    (Join-Path $root 'packaging\windows\Lockbox.iss')
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed ($LASTEXITCODE)" }

$setup = Join-Path $out "Lockbox-Setup-$version.exe"
if (-not (Test-Path $setup)) { throw "Inno Setup didn't make $setup" }
$setup
