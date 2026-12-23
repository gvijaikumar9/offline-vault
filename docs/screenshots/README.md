# Screenshots

Taken from the fictional demo vault (`cargo run --release --example screenshot_demo -p vault-core -- C:\OfflineVault-Demo\Personal.kdbx`,
password `demo-vault-2026`). Every name, account and password in them is made up. 1920x1009, window title bar cropped off.

| File | Alt text |
|---|---|
| `01-unlock-{dark,light}.png` | Offline Vault unlock screen: vault file path and master password field. |
| `02-all-entries-{dark,light}.png` | Main window: sidebar with tags, entry list, and entry details with hidden password and copy buttons. |
| `03-favorites-{dark,light}.png` | Favorites view: starred entries, with Amazon's details and one previous version. |
| `04-password-health-{dark,light}.png` | Password health view: filters for weak, reused, old and missing passwords, with an "Old" warning on the selected entry. |
| `05-recycle-bin-{dark,light}.png` | Recycle Bin: a deleted entry with Restore and Delete permanently buttons. |
| `06-import-{dark,light}.png` | Import & export dialog: import from Bitwarden, 1Password, Chrome / Edge or KeePassXC CSV files. |
| `07-settings-{dark,light}.png` | Settings: theme, opt-in update check, auto-lock, clipboard clearing and master password. |
| `08-about-{dark,light}.png` | About: how data is protected (offline, KDBX 4, Argon2id, ChaCha20) and keyboard shortcuts. |
| `09-new-entry-{dark,light}.png` | New entry form with generator options open and a generated strong password (about 131 bits). |

Re-run the demo seeder and retake these after visible UI changes.
