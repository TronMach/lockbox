# Builds Lockbox's Windows installer: target\installer\Lockbox-Setup-<version>.exe.
#
#   powershell -File tools/package.ps1
#
# Builds lockbox.exe and lockbox-tray.exe (release), downloads WinFsp's own
# installer (checked against the SHA-256 below) and runs Inno Setup 6 on
# packaging\windows\Lockbox.iss. Needs Rust, LLVM (LIBCLANG_PATH, as for any
# build) and Inno Setup 6 (https://jrsoftware.org/isdl.php, or
# `choco install innosetup`). Prints the installer's path.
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
        cargo build --release --locked -p lockbox-cli -p lockbox-tray
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    } finally { Pop-Location }
}
$bin = Join-Path $root 'target\release'
foreach ($exe in 'lockbox.exe', 'lockbox-tray.exe') {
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

$iscc = @(
    (Get-Command iscc.exe -ErrorAction SilentlyContinue | ForEach-Object Source),
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 is not installed (https://jrsoftware.org/isdl.php)' }

& $iscc /Qp "/DAppVersion=$version" "/DBinDir=$bin" "/DWinFspMsi=$msi" "/O$out" `
    (Join-Path $root 'packaging\windows\Lockbox.iss')
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed ($LASTEXITCODE)" }

$setup = Join-Path $out "Lockbox-Setup-$version.exe"
if (-not (Test-Path $setup)) { throw "Inno Setup didn't make $setup" }
$setup
