# Lock and Unlock on Windows 11's first right-click menu: registers or removes Lockbox's sparse package
# (menu\AppxManifest.xml, packed and signed by tools/package.ps1 into lockbox-menu.msix) for the person
# running it. Setup installs this beside lockbox.exe and runs it with Windows PowerShell:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File menu.ps1 -Action Add|Remove|Trust|Status
#
# Exit codes for Add: 0 added (or already there), 2 the package's certificate isn't trusted yet (run Trust as an
# administrator, then Add again), 3 not Windows 11 (the classic menu under Show more options is all there is),
# 4 the package isn't beside this script, 1 anything else.
#
# Trust (administrator) adds lockbox-menu.cer to the computer's Trusted People, which Windows needs before it
# registers a package that isn't from the Store. Each build makes its own certificate and throws its private key
# away after signing, so the certificate can't sign anything else.
param(
    [Parameter(Mandatory)][ValidateSet('Add', 'Remove', 'Trust', 'Status')][string]$Action,
    # Lockbox's install folder, where the package's files (lockbox_menu.dll, lockbox-tray.exe) are.
    [string]$Folder
)
# Windows PowerShell 5.1 leaves $PSScriptRoot empty in param() defaults, so the default is set here.
if (-not $Folder) { $Folder = $PSScriptRoot }

$ErrorActionPreference = 'Stop'
$Name = 'Lockbox.Menu'
$msix = Join-Path $Folder 'lockbox-menu.msix'
$cer = Join-Path $Folder 'lockbox-menu.cer'

function Get-Bundled {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($msix)
    try {
        $reader = New-Object System.IO.StreamReader($zip.GetEntry('AppxManifest.xml').Open())
        try { [xml]$manifest = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $zip.Dispose() }
    [version]$manifest.Package.Identity.Version
}

function Test-Trusted {
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cer)
    [bool](Get-ChildItem Cert:\LocalMachine\TrustedPeople | Where-Object Thumbprint -eq $cert.Thumbprint)
}

try {
    switch ($Action) {
        'Trust' {
            if (-not (Test-Path $cer)) { exit 4 }
            if (-not (Test-Trusted)) {
                Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
            }
            exit 0
        }
        'Add' {
            if ([Environment]::OSVersion.Version.Build -lt 22000) { exit 3 }
            if (-not (Test-Path $msix) -or -not (Test-Path $cer)) { exit 4 }
            $have = Get-AppxPackage -Name $Name
            if ($have -and [version]$have.Version -ge (Get-Bundled)) {
                Write-Output "already there: $($have.PackageFullName)"
                exit 0
            }
            if (-not (Test-Trusted)) { exit 2 }
            Add-AppxPackage -Path $msix -ExternalLocation $Folder -ForceUpdateFromAnyVersion
            Write-Output "added: $((Get-AppxPackage -Name $Name).PackageFullName)"
            exit 0
        }
        'Remove' {
            Get-AppxPackage -Name $Name | Remove-AppxPackage
            exit 0
        }
        'Status' {
            $have = Get-AppxPackage -Name $Name
            if ($have) { Write-Output "on: $($have.PackageFullName)" } else { Write-Output 'off' }
            exit 0
        }
    }
} catch {
    Write-Output "failed: $_"
    exit 1
}
