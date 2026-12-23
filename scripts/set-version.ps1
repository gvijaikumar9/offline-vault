<#
.SYNOPSIS
  Set the app version everywhere it appears.
.DESCRIPTION
  package.json is the source of truth (tauri.conf.json reads it); the Cargo
  manifests are kept in step so `cargo` and the About box agree.
.EXAMPLE
  .\scripts\set-version.ps1 1.0.0
#>
param([Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent

Push-Location $root
try {
    $env:PATH = "$env:USERPROFILE\.cargo\bin;C:\Program Files\nodejs;$env:PATH"
    npm version $Version --no-git-tag-version --allow-same-version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "npm version failed; nothing else was changed" }
    foreach ($toml in 'src-tauri\Cargo.toml', 'crates\vault-core\Cargo.toml') {
        $text = Get-Content $toml -Raw
        # Only the [package] version (the first `version = ` line).
        $updated = [regex]::new('(?m)^version = "[^"]+"').Replace($text, "version = `"$Version`"", 1)
        Set-Content $toml $updated -NoNewline
    }
    # vault-core is referenced by version from the app crate too.
    $app = Get-Content 'src-tauri\Cargo.toml' -Raw
    $app = $app -replace 'vault-core = \{ version = "[^"]+"', "vault-core = { version = `"$Version`""
    Set-Content 'src-tauri\Cargo.toml' $app -NoNewline
    # Keep Cargo.lock in step, so `--locked` builds keep working.
    cargo update --workspace --offline | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "cargo update failed" }
    Write-Host "Version set to $Version (package.json, src-tauri/Cargo.toml, crates/vault-core/Cargo.toml)."
}
finally { Pop-Location }
