# Offline Vault

An offline, cross-platform password manager (Windows, macOS, Linux). No telemetry, no accounts, no cloud.
The only network code is an opt-in update check (off by default; see [Releases](#releases-windows)).

![Offline Vault main window: sidebar with tags, entry list and entry details](docs/screenshots/03-favorites-dark.png)

## Features

- Vaults are standard KeePass **KDBX 4** files (Argon2id + ChaCha20), so KeePassXC and other KeePass apps open them too
- Favorites, tags, search, filter and sort
- Password generator, strength meter and **password health** (weak, reused, old, missing)
- Read-only history of earlier versions, and a Recycle Bin
- Import from Bitwarden, 1Password, Chrome / Edge and KeePassXC CSV files; CSV export
- Auto-lock, clipboard clearing, light and dark themes
- Installer, MSI and a portable build for USB drives

| | |
|---|---|
| ![Password health view with weak, reused, old and no-password filters](docs/screenshots/04-password-health-dark.png) | ![New entry form with password generator options](docs/screenshots/09-new-entry-dark.png) |
| ![Recycle Bin with Restore and Delete permanently](docs/screenshots/05-recycle-bin-light.png) | ![Settings: theme, update check, auto-lock and clipboard clearing](docs/screenshots/07-settings-light.png) |

More in [docs/screenshots](docs/screenshots/).

## Download

Get it from [Releases](https://github.com/gvijaikumar9/offline-vault/releases/latest):

- **Windows 10 / 11:** installer, MSI or portable zip
- **macOS 11+:** universal dmg (Apple Silicon and Intel)
- **Linux x86_64** (glibc 2.34+: Ubuntu 22.04+, Debian 12+, Fedora 35+): `.deb`, `.rpm` or AppImage

The builds are not code-signed or notarized yet. On Windows, SmartScreen may warn on first run (More info, then Run
anyway). On macOS, the first open is blocked once: allow it in System Settings > Privacy & Security > Open Anyway.
Check the file against `SHA256SUMS.txt` first.

## Layout

| Path | What |
|---|---|
| `crates/vault-core` | Rust vault engine: KDBX 4 read/write, Argon2id, atomic saves, password generator. No UI, no network. |
| `src-tauri/` | Tauri 2 shell: the IPC commands (the only way the UI reaches the vault), clipboard handling, auto-lock, settings, portable mode, update check. |
| `src/` | React + TypeScript UI. Never holds the master key; sees a password only on an explicit "show". |
| `scripts/` | `set-version.ps1`, `build-windows.ps1`. |

## Vault format

Vaults are standard **KDBX 4** files, so they also open in KeePassXC, KeePassDX and Strongbox.

New vaults use:
- **Argon2id** key derivation (default 64 MiB / 3 passes / 2 lanes; tune with `KdfParams::calibrate`)
- **ChaCha20** outer encryption with KDBX 4 HMAC-SHA256 block authentication
- **ChaCha20** for protected fields (password, notes)

## Safety properties (tested)

- Wrong password gives `WrongPassword`. Tampered, truncated or garbage files return errors and never panic.
- No title, username or password appears as plaintext in the file.
- Each save is decrypted again in memory before it is written, then written via temp file + atomic rename,
  with 3 rotating backups (`vault.kdbx.bak1` is the newest).
- A save never overwrites a file another program (KeePassXC, a sync client) changed since it was opened here;
  backups rotate only after the new file is safely in place.
- Key-derivation cost is checked from the file header before any work, so a hostile file cannot exhaust memory or hang
  the app; vault files over 512 MB are refused.
- Changing the master password or KDF settings rolls back if the save fails.
- Entry history is capped at 10 versions (KeePass default).
- List and search results (`EntrySummary`) never contain secrets; secrets are returned as `SecretString` (wiped on drop).
- The password generator uses the OS CSPRNG with unbiased rejection sampling.

## App hardening

- The UI is treated as untrusted: it cannot name files. Open / New / Import / Export use native dialogs opened from
  Rust, and Rust only accepts paths chosen there (plus the remembered and default vault). Capabilities grant the UI
  nothing but listening for app events.
- The window cannot navigate away from the bundled UI or open new windows; strict CSP; prototype freezing.
- Export to CSV and changing the master password require the master password again.
- Copy happens in Rust (excluded from Windows clipboard history and cloud sync); the clipboard is cleared on a timer,
  on lock and when the app exits. Screen capture is blocked by default.
- Release builds abort on panic rather than continue with half-changed state.

## Develop

```sh
cargo test                                            # full suite
cargo clippy --all-targets -- -D warnings
cargo run --release --example calibrate -p vault-core # unlock timing on this machine
cargo run --release --example screenshot_demo -p vault-core -- C:\OfflineVault-Demo\Personal.kdbx
                                                      # fictional, realistic vault for screenshots (password demo-vault-2026)
```

## KeePassXC compatibility (verified with keepassxc-cli 2.8.0)

- Vaults created here open in KeePassXC with every field intact (Unicode included), and KeePassXC reports ChaCha20 + Argon2id.
- Vaults created or edited by KeePassXC open here, including nested groups and history.
- **KDBX 3.x vaults** (made by older KeePass, or by `keepassxc-cli db-create`) are readable, but saving them returns
  `NeedsFormatUpgrade`. Call `upgrade_format(kdf)` after asking the user: it converts the vault to KDBX 4 / Argon2id and
  keeps the original as a backup. KeePassXC opens the upgraded file.
- Regression fixtures made by KeePassXC are in `crates/vault-core/tests/fixtures` (test password in its README).

Helper for manual checks: `VAULT_PW=... cargo run --example interop -p vault-core -- create|dump|add|upgrade <path>`.

## Releases (Windows)

```powershell
.\scripts\set-version.ps1 1.0.0     # package.json is the source of truth; Cargo manifests follow
.\scripts\build-windows.ps1         # -> release\<version>\
```

| File | What it is |
|---|---|
| `OfflineVault_<v>_x64-setup.exe` | Per-user installer (no admin rights) |
| `OfflineVault_<v>_x64_en-US.msi` | MSI for managed / IT deployment |
| `OfflineVault_<v>_x64-portable.zip` | Unzip and run. The `offline-vault.portable` marker keeps settings and the WebView profile in a `data` folder beside the exe; vaults inside the folder are remembered by relative path (USB drives) |
| `SHA256SUMS.txt` | Publish with the release |

macOS and Linux are built on GitHub Actions: after the release exists, run **Release (macOS)** and **Release (Linux)**
from the Actions tab with the tag (`.github/workflows/release-*.yml`). Each runs the tests, builds, and attaches its
files and checksums to the release.

Publish on GitHub with a tag `v<version>`. The app's opt-in update check (Settings, off by default) reads
`https://api.github.com/repos/gvijaikumar9/offline-vault/releases/latest` and links to the release page; it is the
app's only network code (`src-tauri/src/updates.rs`) and sends no vault data. Change `RELEASES_REPO` there and
`bundle.homepage` in `tauri.conf.json` if the repository name differs.

## License

MIT. See [LICENSE](LICENSE).
