//! `vault-core`: the offline password vault engine.
//!
//! Vaults are stored as **KDBX 4** files (the KeePass format), so they open in
//! KeePassXC, KeePassDX, Strongbox and other KeePass-compatible apps.
//!
//! Defaults for new vaults:
//! - Key derivation: **Argon2id** (memory-hard), parameters in [`KdfParams`]
//! - Outer encryption: **ChaCha20** with KDBX 4 HMAC-SHA256 block authentication
//! - Inner (protected-field) encryption: **ChaCha20**
//!
//! Design rules:
//! - No network code. Nothing in this crate opens a socket.
//! - Secrets cross the API only as [`SecretString`], which is wiped on drop.
//! - Listing and searching return [`EntrySummary`] values, which never contain a password.
//! - Saves are verified (re-decrypted in memory) before touching disk, then written
//!   atomically (temp file + rename) with rotating backups.
//! - A save never overwrites a file another program changed since it was opened.
//! - Key-derivation cost is checked from the file header before any work, so a
//!   hostile file cannot exhaust memory or hang the app.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod generator;
mod header;
mod health;
mod kdf;
mod storage;
mod transfer;
mod vault;

pub use error::{Result, VaultError};
pub use generator::{PasswordSpec, generate_password};
pub use health::{OLD_AFTER_DAYS, PasswordHealth, WEAK_BELOW, strength_score};
pub use kdf::KdfParams;
pub use secrecy::{ExposeSecret, SecretString};
pub use transfer::{
    CsvFormat, DuplicateFinder, ExportFormat, ImportRow, MAX_IMPORT_BYTES, OTP_FIELD, ParsedCsv, parse_import_csv,
};
pub use uuid::Uuid;
pub use vault::{
    EntrySummary, EntryUpdate, EntryVersion, MAX_VAULT_BYTES, NewEntry, TrashedEntry, Vault, read_capped,
};
