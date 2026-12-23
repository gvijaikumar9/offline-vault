<#
.SYNOPSIS
  Build the Windows release: installer (.exe), MSI, portable .zip and checksums.
.DESCRIPTION
  Output goes to release\<version>\ :
    OfflineVault_<v>_x64-setup.exe      per-user installer (no admin rights)
    OfflineVault_<v>_x64_en-US.msi      for IT / managed deployment
    OfflineVault_<v>_x64-portable.zip   unzip and run; settings stay in the folder
    SHA256SUMS.txt                      checksums to publish with the release
  Runs the test suite first (skip with -SkipTests) and installs npm packages
  exactly as locked (npm ci), so a release is built from known inputs.
.EXAMPLE
  .\scripts\build-windows.ps1
#>
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\Program Files\nodejs;$env:PATH"

Push-Location $root
try {
    $version = (Get-Content package.json -Raw | ConvertFrom-Json).version
    Write-Host "Building Offline Vault $version for Windows..." -ForegroundColor Cyan

    npm ci
    if ($LASTEXITCODE -ne 0) { throw "npm ci failed" }
    if (-not $SkipTests) {
        cargo test --workspace
        if ($LASTEXITCODE -ne 0) { throw "tests failed" }
    }

    # Old bundles would otherwise be picked up by the copy below.
    $bundle = Join-Path $root 'target\release\bundle'
    if (Test-Path $bundle) { Remove-Item $bundle -Recurse -Force }

    npx tauri build --bundles nsis,msi
    if ($LASTEXITCODE -ne 0) { throw "tauri build failed" }

    $out = Join-Path $root "release\$version"
    if (Test-Path $out) { Remove-Item $out -Recurse -Force }
    New-Item -ItemType Directory -Force $out | Out-Null

    # No spaces in release file names: GitHub turns them into dots on upload,
    # which would no longer match SHA256SUMS.txt.
    Copy-Item (Get-ChildItem "$bundle\nsis\*_${version}_x64-setup.exe").FullName (Join-Path $out "OfflineVault_${version}_x64-setup.exe")
    $msi = Get-ChildItem "$bundle\msi\*_${version}_x64_*.msi"
    Copy-Item $msi.FullName (Join-Path $out ($msi.Name -replace '^.*?_', 'OfflineVault_'))

    # ---- portable .zip: the exe, the marker that switches on portable mode, a readme.
    $stageName = "OfflineVault_$version"
    $stage = Join-Path $env:TEMP "ov-portable\$stageName"
    if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
    New-Item -ItemType Directory -Force $stage | Out-Null
    Copy-Item 'target\release\offline-vault.exe' (Join-Path $stage 'OfflineVault.exe')
    Set-Content (Join-Path $stage 'offline-vault.portable') @'
This file switches Offline Vault into portable mode.
Settings are kept in the "data" folder next to OfflineVault.exe and nothing is
written to your user profile. Delete this file to use the normal (installed) mode.
'@
    Set-Content (Join-Path $stage 'README.txt') @"
Offline Vault $version (portable)

Run OfflineVault.exe. Nothing is installed and nothing is written outside this folder:
settings go in the "data" folder that appears here on first run.

Tip: keep your vault (.kdbx) in this folder too. Its location is then remembered
relative to the app, so the folder keeps working from a USB drive whatever drive
letter it gets.

Requires the Microsoft Edge WebView2 Runtime, which Windows 10 and 11 normally have.
If the app does not start, install it from https://developer.microsoft.com/microsoft-edge/webview2/

Your vault is a KeePass KDBX 4 file and also opens in KeePassXC.
"@
    $zip = Join-Path $out "OfflineVault_${version}_x64-portable.zip"
    Compress-Archive -Path $stage -DestinationPath $zip -CompressionLevel Optimal
    Remove-Item (Split-Path $stage -Parent) -Recurse -Force

    # ---- checksums
    $sums = Get-ChildItem $out -File | Where-Object Name -ne 'SHA256SUMS.txt' | ForEach-Object {
        "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
    }
    Set-Content (Join-Path $out 'SHA256SUMS.txt') $sums

    Write-Host "`nRelease files in $out" -ForegroundColor Green
    Get-ChildItem $out | Format-Table Name, @{ n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } } -AutoSize
}
finally { Pop-Location }
