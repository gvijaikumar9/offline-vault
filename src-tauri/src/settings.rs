//! Non-secret app preferences, stored as JSON in the app's config folder
//! (beside the app in portable mode; see paths.rs).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

use crate::{
    commands::{AUTO_LOCK_RANGE, CLIPBOARD_RANGE},
    paths::AppPaths,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// Last vault opened, offered on the unlock screen. Relative to the app
    /// folder in portable mode when the vault is inside it.
    pub last_vault: Option<String>,
    /// Lock after this many idle minutes (0 = never).
    pub auto_lock_minutes: u64,
    /// Clear copied values after this many seconds (0 = never).
    pub clipboard_clear_seconds: u64,
    /// "system", "light" or "dark".
    pub theme: String,
    /// Opt-in weekly check for a newer release on GitHub. Off by default.
    pub check_updates: bool,
    /// When the last update check succeeded (Unix seconds).
    pub last_update_check: Option<i64>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            last_vault: None,
            auto_lock_minutes: 5,
            clipboard_clear_seconds: 20,
            theme: "system".into(),
            check_updates: false,
            last_update_check: None,
        }
    }
}

impl Settings {
    /// The file is plain JSON anyone can edit: bring every value back into range.
    fn sanitized(mut self) -> Self {
        let d = Settings::default();
        if self.auto_lock_minutes != 0 && !AUTO_LOCK_RANGE.contains(&self.auto_lock_minutes) {
            self.auto_lock_minutes = d.auto_lock_minutes;
        }
        if self.clipboard_clear_seconds != 0 && !CLIPBOARD_RANGE.contains(&self.clipboard_clear_seconds) {
            self.clipboard_clear_seconds = d.clipboard_clear_seconds;
        }
        if !matches!(self.theme.as_str(), "system" | "light" | "dark") {
            self.theme = d.theme;
        }
        self
    }
}

const MAX_SETTINGS_BYTES: u64 = 64 * 1024;

fn file(app: &AppHandle) -> PathBuf {
    app.state::<AppPaths>().config_dir.join("settings.json")
}

pub fn load(app: &AppHandle) -> Settings {
    vault_core::read_capped(&file(app), MAX_SETTINGS_BYTES)
        .ok()
        .and_then(|b| serde_json::from_slice::<Settings>(&b).ok())
        .unwrap_or_default()
        .sanitized()
}

/// Write via a temp file and rename, so a crash never leaves half a file.
/// Failures are not fatal: the settings stay in effect for this session.
pub fn save(app: &AppHandle, s: &Settings) {
    let path = file(app);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let Ok(json) = serde_json::to_vec_pretty(s) else { return };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, json).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}
