use std::path::PathBuf;

use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use uuid::Uuid;

/// Result type used across `vault-core`.
pub type Result<T> = std::result::Result<T, VaultError>;

/// Everything that can go wrong in the vault engine.
///
/// Messages are safe to show to the user: they never contain secret values.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VaultError {
    /// The master password (or key) does not match the vault.
    #[error("wrong master password")]
    WrongPassword,

    /// An empty master password was supplied.
    #[error("the master password cannot be empty")]
    EmptyPassword,

    /// `create` was called on a path that already exists.
    #[error("a file already exists at {0}")]
    AlreadyExists(PathBuf),

    /// No entry with this id exists in the vault.
    #[error("entry not found: {0}")]
    EntryNotFound(Uuid),

    /// KDF parameters are outside the allowed range.
    #[error("invalid key-derivation settings: {0}")]
    InvalidKdfParams(&'static str),

    /// The file asks for an unreasonable amount of key-derivation work
    /// (damaged or hostile file); it was not opened.
    #[error("this vault file was not opened because {0}")]
    KdfTooCostly(&'static str),

    /// The vault file was changed by another program since it was opened or
    /// last saved here; saving would overwrite those changes, so nothing was written.
    #[error(
        "the vault file was changed by another program since it was opened here. Your last change was not saved; lock and reopen the vault to load the other changes"
    )]
    ChangedOnDisk,

    /// A file is larger than this app will load.
    #[error("the file is too large ({0} MB maximum)")]
    TooLarge(u64),

    /// Password generator settings are invalid.
    #[error("invalid password generator settings: {0}")]
    InvalidGeneratorSpec(&'static str),

    /// The file is a KeePass database this engine cannot write (for example KDBX 3).
    #[error("unsupported vault format: {0}")]
    Unsupported(String),

    /// The vault is in an older KeePass format (KDBX 3.x). It can be read, but
    /// must be upgraded with [`crate::Vault::upgrade_format`] before it can be saved.
    #[error("this vault uses an older KeePass format (KDBX 3); upgrade it to KDBX 4 to save changes")]
    NeedsFormatUpgrade,

    /// The file is damaged or is not a KDBX file.
    #[error("the vault file is damaged or not a KDBX file ({0})")]
    Corrupt(String),

    /// The freshly encrypted vault did not decrypt back correctly; nothing was written.
    #[error("the saved vault failed verification; the file on disk was left untouched")]
    VerifyFailed,

    /// Encryption or serialization failed while saving.
    #[error("could not encrypt the vault: {0}")]
    Save(String),

    /// The operating system's random number generator failed.
    #[error("the system random number generator failed: {0}")]
    Random(String),

    /// An import file could not be read.
    #[error("could not import: {0}")]
    Import(String),

    /// File system error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl From<DatabaseOpenError> for VaultError {
    fn from(e: DatabaseOpenError) -> Self {
        match e {
            DatabaseOpenError::Io(io) => VaultError::Io(io),
            DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => VaultError::WrongPassword,
            DatabaseOpenError::UnsupportedVersion => {
                VaultError::Unsupported("this KeePass version is not supported".into())
            }
            other => VaultError::Corrupt(other.to_string()),
        }
    }
}

impl From<getrandom::Error> for VaultError {
    fn from(e: getrandom::Error) -> Self {
        VaultError::Random(e.to_string())
    }
}
