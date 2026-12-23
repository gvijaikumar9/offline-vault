//! Where the app keeps its own files, and portable mode.
//!
//! Portable mode is switched on by a marker file next to the executable
//! (shipped in the portable .zip). Then settings and the WebView profile live
//! in a `data` folder beside the app instead of the user profile, nothing is
//! written elsewhere, and vault paths under the app folder are stored relative
//! to it, so the whole folder can move between drives and computers.

use std::path::{Path, PathBuf};

use tauri::{AppHandle, Manager};

/// File that turns on portable mode when it sits next to the executable.
pub const PORTABLE_MARKER: &str = "offline-vault.portable";

pub struct AppPaths {
    pub portable: bool,
    /// Folder of the executable (portable) or the user's Documents folder (installed).
    base: PathBuf,
    /// Folder for settings.json.
    pub config_dir: PathBuf,
    /// WebView profile folder (portable only; installed builds use the OS default).
    pub webview_dir: Option<PathBuf>,
}

impl AppPaths {
    pub fn detect(app: &AppHandle) -> Self {
        let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
        if let Some(dir) = exe_dir.filter(|d| d.join(PORTABLE_MARKER).is_file()) {
            let data = dir.join("data");
            return AppPaths {
                portable: true,
                config_dir: data.clone(),
                webview_dir: Some(data.join("webview")),
                base: dir,
            };
        }
        let path = app.path();
        AppPaths {
            portable: false,
            config_dir: path.app_config_dir().unwrap_or_else(|_| PathBuf::from(".")),
            webview_dir: None,
            base: path.document_dir().unwrap_or_else(|_| PathBuf::from(".")),
        }
    }

    /// Where a new vault goes by default.
    pub fn default_vault(&self) -> PathBuf {
        if self.portable {
            self.base.join("vault.kdbx")
        } else {
            self.base.join("OfflineVault").join("vault.kdbx")
        }
    }

    /// How to remember a vault path in settings: relative to the app folder
    /// when portable and the vault is inside it, absolute otherwise.
    pub fn to_stored(&self, vault: &Path) -> String {
        if self.portable
            && let Ok(rel) = vault.strip_prefix(&self.base)
        {
            return rel.display().to_string();
        }
        vault.display().to_string()
    }

    /// Turn a stored path back into a full path.
    pub fn resolve(&self, stored: &str) -> PathBuf {
        let p = PathBuf::from(stored);
        if p.is_absolute() { p } else { self.base.join(p) }
    }
}
