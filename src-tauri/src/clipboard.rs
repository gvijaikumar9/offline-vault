//! Clipboard handling for secrets: excluded from clipboard history / cloud sync,
//! cleared automatically, and only cleared if it still holds what we put there.

use std::{sync::Mutex, thread, time::Duration};

use arboard::Clipboard;
use tauri::{AppHandle, Manager};
use vault_core::{ExposeSecret, SecretString};

use crate::state::AppState;

#[derive(Default)]
pub struct SecureClipboard {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    // Kept alive for the app's lifetime: on Linux (X11/Wayland) the copied
    // text disappears when the owning Clipboard is dropped.
    clipboard: Option<Clipboard>,
    /// What we last copied, so we never wipe something the user copied later.
    ours: Option<SecretString>,
    generation: u64,
}

impl SecureClipboard {
    /// Copy `text`; it is cleared after `clear_after` unless replaced first.
    /// `None` = never cleared on a timer (it is still cleared when the vault locks).
    pub fn copy(&self, app: &AppHandle, text: SecretString, clear_after: Option<Duration>) -> Result<(), String> {
        let generation = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.clipboard.is_none() {
                inner.clipboard = Some(Clipboard::new().map_err(|e| e.to_string())?);
            }
            let cb = inner.clipboard.as_mut().expect("just created");
            set_concealed(cb, text.expose_secret())?;
            inner.ours = Some(text);
            inner.generation += 1;
            inner.generation
        };

        let Some(clear_after) = clear_after else { return Ok(()) };
        let app = app.clone();
        thread::spawn(move || {
            thread::sleep(clear_after);
            app.state::<AppState>().clipboard.clear_if_generation(generation);
        });
        Ok(())
    }

    /// Clear now if the clipboard still holds our last copy (used on lock/exit).
    pub fn clear_if_ours(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::clear_locked(&mut inner);
    }

    fn clear_if_generation(&self, generation: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.generation == generation {
            Self::clear_locked(&mut inner);
        }
    }

    fn clear_locked(inner: &mut Inner) {
        let Some(ours) = inner.ours.take() else { return };
        if let Some(cb) = inner.clipboard.as_mut() {
            // If the clipboard can't be read (Wayland while unfocused), clear it
            // anyway: leaving a password behind is worse than wiping a later copy.
            // Non-text content (an image) means the user copied something else since.
            let still_ours = match cb.get_text() {
                Ok(t) => t == ours.expose_secret(),
                Err(arboard::Error::ContentNotAvailable) => false,
                Err(_) => true,
            };
            if still_ours {
                let _ = cb.clear();
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn set_concealed(cb: &mut Clipboard, text: &str) -> Result<(), String> {
    use arboard::SetExtWindows;
    cb.set()
        .exclude_from_history()
        .exclude_from_cloud()
        .text(text.to_owned())
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
fn set_concealed(cb: &mut Clipboard, text: &str) -> Result<(), String> {
    use arboard::SetExtApple;
    cb.set().exclude_from_history().text(text.to_owned()).map_err(|e| e.to_string())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn set_concealed(cb: &mut Clipboard, text: &str) -> Result<(), String> {
    use arboard::SetExtLinux;
    cb.set().exclude_from_history().text(text.to_owned()).map_err(|e| e.to_string())
}
