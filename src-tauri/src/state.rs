use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use vault_core::{ImportRow, Vault};

use crate::{clipboard::SecureClipboard, settings::Settings};

/// What a file chosen in a native dialog may be used for. The webview cannot
/// name arbitrary paths: Rust only acts on paths the user picked in a dialog
/// Rust itself opened (plus the remembered and default vault locations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    OpenVault,
    NewVault,
    Import,
    Export,
}

/// Everything the backend holds. The unlocked vault (and with it the master
/// key) lives only here, never in the webview.
pub struct AppState {
    vault: Mutex<Option<Vault>>,
    last_activity: Mutex<Instant>,
    pub settings: Mutex<Settings>,
    pub clipboard: SecureClipboard,
    /// Rows read by `import_preview`, waiting for the user to confirm. Never sent to the UI.
    pending_import: Mutex<Option<Vec<ImportRow>>>,
    /// Paths the user chose in a native dialog this session.
    approved: Mutex<HashSet<(Purpose, PathBuf)>>,
}

impl AppState {
    pub fn new(settings: Settings) -> Self {
        AppState {
            vault: Mutex::new(None),
            last_activity: Mutex::new(Instant::now()),
            settings: Mutex::new(settings),
            clipboard: SecureClipboard::default(),
            pending_import: Mutex::new(None),
            approved: Mutex::new(HashSet::new()),
        }
    }

    /// Lock poisoning only happens after a panic elsewhere. Release builds
    /// abort on panic, so this only matters in debug builds; recover the data
    /// rather than crash there.
    fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn vault(&self) -> MutexGuard<'_, Option<Vault>> {
        Self::guard(&self.vault)
    }

    pub fn pending_import(&self) -> MutexGuard<'_, Option<Vec<ImportRow>>> {
        Self::guard(&self.pending_import)
    }

    pub fn settings(&self) -> MutexGuard<'_, Settings> {
        Self::guard(&self.settings)
    }

    pub fn is_unlocked(&self) -> bool {
        self.vault().is_some()
    }

    /// Switch to a newly opened vault. Rows previewed for the previous vault are dropped.
    pub fn set_vault(&self, v: Vault) {
        let mut guard = self.vault();
        Self::guard(&self.pending_import).take();
        *guard = Some(v);
        drop(guard);
        self.touch();
    }

    /// Drop the vault (wiping the master key) and clear anything we copied.
    /// Holds the vault lock while clearing the pending import, so an
    /// in-flight import preview cannot store rows after the lock.
    pub fn lock(&self) {
        let mut guard = self.vault();
        guard.take();
        Self::guard(&self.pending_import).take();
        drop(guard);
        Self::guard(&self.approved).retain(|(p, _)| matches!(p, Purpose::OpenVault | Purpose::NewVault));
        self.clipboard.clear_if_ours();
    }

    pub fn touch(&self) {
        *Self::guard(&self.last_activity) = Instant::now();
    }

    pub fn idle_for(&self) -> Duration {
        Self::guard(&self.last_activity).elapsed()
    }

    /// `None` when auto-lock is turned off (`auto_lock_minutes == 0`).
    pub fn auto_lock_after(&self) -> Option<Duration> {
        match self.settings().auto_lock_minutes {
            0 => None,
            m => Some(Duration::from_secs(m.saturating_mul(60))),
        }
    }

    pub fn approve(&self, purpose: Purpose, path: PathBuf) {
        Self::guard(&self.approved).insert((purpose, path));
    }

    pub fn is_approved(&self, purpose: Purpose, path: &Path) -> bool {
        Self::guard(&self.approved).contains(&(purpose, path.to_path_buf()))
    }

    /// Use up a one-time approval (exports: one file per dialog).
    pub fn take_approval(&self, purpose: Purpose, path: &Path) -> bool {
        Self::guard(&self.approved).remove(&(purpose, path.to_path_buf()))
    }
}
