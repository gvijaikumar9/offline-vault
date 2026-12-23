//! The IPC surface: the only way the webview can reach the vault.
//!
//! Rules: list/detail calls never return the password. A password leaves
//! Rust only through `reveal_password` / `reveal_history_password` (explicit user action). Copy happens
//! entirely in Rust, so copying never sends the secret to the webview.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use vault_core::{ExposeSecret, KdfParams, SecretString, Uuid, Vault, VaultError};

use crate::{
    paths::AppPaths,
    settings,
    state::{AppState, Purpose},
    updates,
};

// ------------------------------------------------------------------ errors

#[derive(Debug, Serialize)]
pub struct CmdError {
    kind: &'static str,
    message: String,
}

impl CmdError {
    fn locked() -> Self {
        CmdError { kind: "locked", message: "The vault is locked.".into() }
    }
    fn invalid(message: impl Into<String>) -> Self {
        CmdError { kind: "invalid", message: message.into() }
    }
}

impl From<VaultError> for CmdError {
    fn from(e: VaultError) -> Self {
        let kind = match &e {
            VaultError::WrongPassword => "wrong_password",
            VaultError::EntryNotFound(_) => "not_found",
            VaultError::NeedsFormatUpgrade => "needs_upgrade",
            VaultError::ChangedOnDisk => "changed_on_disk",
            VaultError::AlreadyExists(_)
            | VaultError::EmptyPassword
            | VaultError::InvalidKdfParams(_)
            | VaultError::InvalidGeneratorSpec(_)
            | VaultError::TooLarge(_)
            | VaultError::KdfTooCostly(_) => "invalid",
            _ => "error",
        };
        CmdError { kind, message: e.to_string() }
    }
}

type CmdResult<T> = Result<T, CmdError>;

const MIN_MASTER_LEN: usize = 8;

// ------------------------------------------------------------------ DTOs

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartInfo {
    last_vault: Option<String>,
    last_vault_exists: bool,
    default_path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    unlocked: bool,
    path: Option<String>,
    needs_upgrade: bool,
    entry_count: usize,
    auto_lock_minutes: u64,
    clipboard_clear_seconds: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryItem {
    id: String,
    title: String,
    username: String,
    url: String,
    group: String,
    tags: Vec<String>,
    has_password: bool,
    /// Unix seconds (UTC); the UI shows them in local time.
    created: Option<i64>,
    modified: Option<i64>,
}

impl From<vault_core::EntrySummary> for EntryItem {
    fn from(e: vault_core::EntrySummary) -> Self {
        EntryItem {
            id: e.id.to_string(),
            title: e.title,
            username: e.username,
            url: e.url,
            group: e.group,
            tags: e.tags,
            has_password: e.has_password,
            created: e.created,
            modified: e.modified,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryDetail {
    #[serde(flatten)]
    item: EntryItem,
    notes: String,
    history_len: usize,
    /// In the recycle bin: when it was deleted and where Restore puts it.
    trashed: bool,
    deleted: Option<i64>,
    from_group: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashItem {
    #[serde(flatten)]
    item: EntryItem,
    deleted: Option<i64>,
    from_group: String,
}

// ------------------------------------------------------------------ helpers

fn parse_id(id: &str) -> CmdResult<Uuid> {
    Uuid::parse_str(id).map_err(|_| CmdError::invalid("bad entry id"))
}

/// Run `f` on the unlocked vault, counting the call as user activity.
fn with_vault<T>(state: &AppState, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
    state.touch();
    let mut guard = state.vault();
    let vault = guard.as_mut().ok_or_else(CmdError::locked)?;
    f(vault)
}

/// Key derivation takes ~0.5-1 s: run it off the UI thread.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> CmdResult<T> + Send + 'static) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| CmdError { kind: "error", message: e.to_string() })?
}

fn remember_vault(app: &AppHandle, path: &std::path::Path) {
    let stored = app.state::<AppPaths>().to_stored(path);
    let state = app.state::<AppState>();
    let mut s = state.settings();
    s.last_vault = Some(stored);
    settings::save(app, &s);
}

// ------------------------------------------------------------------ commands

#[tauri::command(async)]
pub fn get_start_info(paths: State<'_, AppPaths>, state: State<'_, AppState>) -> StartInfo {
    let last_vault = state.settings().last_vault.as_deref().map(|p| paths.resolve(p));
    StartInfo {
        last_vault_exists: last_vault.as_deref().is_some_and(std::path::Path::exists),
        last_vault: last_vault.map(|p| p.display().to_string()),
        default_path: paths.default_vault().display().to_string(),
    }
}

#[tauri::command(async)]
pub fn get_status(state: State<'_, AppState>) -> Status {
    let (auto_lock_minutes, clipboard_clear_seconds) = {
        let s = state.settings();
        (s.auto_lock_minutes, s.clipboard_clear_seconds)
    };
    let guard = state.vault();
    match guard.as_ref() {
        Some(v) => Status {
            unlocked: true,
            path: Some(v.path().display().to_string()),
            needs_upgrade: v.needs_format_upgrade(),
            entry_count: v.entries().len(),
            auto_lock_minutes,
            clipboard_clear_seconds,
        },
        None => Status {
            unlocked: false,
            path: None,
            needs_upgrade: false,
            entry_count: 0,
            auto_lock_minutes,
            clipboard_clear_seconds,
        },
    }
}

// ------------------------------------------------------------------ file choice
// The webview never names a path Rust acts on by itself: files are picked in a
// native dialog opened here, and only those paths (plus the remembered and the
// default vault) are accepted back. A compromised UI therefore can't read,
// overwrite or export to arbitrary files or network shares.

fn file_dialog(app: &AppHandle) -> tauri_plugin_dialog::FileDialogBuilder<tauri::Wry> {
    use tauri_plugin_dialog::DialogExt;
    let dialog = app.dialog().file();
    match app.get_webview_window("main") {
        Some(w) => dialog.set_parent(&w),
        None => dialog,
    }
}

fn into_path(picked: Option<tauri_plugin_dialog::FilePath>) -> Option<PathBuf> {
    picked.and_then(|f| f.into_path().ok())
}

fn with_extension_if_missing(mut p: PathBuf, ext: &str) -> PathBuf {
    if !p.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext)) {
        p.as_mut_os_string().push(format!(".{ext}"));
    }
    p
}

fn approve(app: &AppHandle, purpose: Purpose, path: PathBuf) -> String {
    let shown = path.display().to_string();
    app.state::<AppState>().approve(purpose, path);
    shown
}

/// A vault path the user chose in a dialog, or the remembered / default vault.
fn vault_path_allowed(app: &AppHandle, path: &Path) -> bool {
    let state = app.state::<AppState>();
    if state.is_approved(Purpose::OpenVault, path) || state.is_approved(Purpose::NewVault, path) {
        return true;
    }
    let paths = app.state::<AppPaths>();
    let last = state.settings().last_vault.as_deref().map(|p| paths.resolve(p));
    last.as_deref() == Some(path) || paths.default_vault() == path
}

fn check_vault_path(app: &AppHandle, path: &Path) -> CmdResult<()> {
    if vault_path_allowed(app, path) {
        Ok(())
    } else {
        Err(CmdError::invalid("Choose the vault file with Open or New."))
    }
}

/// "Open" on the unlock screen. Returns the chosen path, or null if cancelled.
#[tauri::command]
pub async fn pick_vault_file(app: AppHandle) -> CmdResult<Option<String>> {
    blocking(move || {
        let picked = file_dialog(&app)
            .set_title("Open a vault")
            .add_filter("KeePass vault", &["kdbx"])
            .blocking_pick_file();
        Ok(into_path(picked).map(|p| approve(&app, Purpose::OpenVault, p)))
    })
    .await
}

/// "New" on the unlock screen. Returns the chosen path, or null if cancelled.
#[tauri::command]
pub async fn pick_new_vault_file(app: AppHandle) -> CmdResult<Option<String>> {
    let default = app.state::<AppPaths>().default_vault();
    blocking(move || {
        let mut dialog = file_dialog(&app)
            .set_title("Create a new vault")
            .add_filter("KeePass vault", &["kdbx"])
            .set_file_name(default.file_name().map_or("vault.kdbx".into(), |n| n.to_string_lossy()));
        if let Some(dir) = default.parent().filter(|d| d.is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        let picked = into_path(dialog.blocking_save_file()).map(|p| with_extension_if_missing(p, "kdbx"));
        Ok(picked.map(|p| approve(&app, Purpose::NewVault, p)))
    })
    .await
}

/// Whether a vault file exists. Only answers for paths the app may use.
#[tauri::command(async)]
pub fn path_exists(app: AppHandle, path: String) -> bool {
    let path = PathBuf::from(path);
    vault_path_allowed(&app, &path) && path.is_file()
}

#[tauri::command]
pub async fn create_vault(app: AppHandle, path: String, password: String) -> CmdResult<()> {
    let password = SecretString::from(password);
    if password.expose_secret().chars().count() < MIN_MASTER_LEN {
        return Err(CmdError::invalid(format!("Use a master password of at least {MIN_MASTER_LEN} characters.")));
    }
    let path = PathBuf::from(path);
    check_vault_path(&app, &path)?;
    let app2 = app.clone();
    blocking(move || {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(VaultError::from)?;
        }
        let kdf = KdfParams::calibrate(Duration::from_millis(500), 64, 2)?;
        let vault = Vault::create(&path, &password, kdf)?;
        remember_vault(&app2, &path);
        app2.state::<AppState>().set_vault(vault);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn unlock_vault(app: AppHandle, path: String, password: String) -> CmdResult<()> {
    let password = SecretString::from(password);
    let path = PathBuf::from(path);
    check_vault_path(&app, &path)?;
    let app2 = app.clone();
    blocking(move || {
        let vault = Vault::open(&path, &password)?;
        remember_vault(&app2, &path);
        app2.state::<AppState>().set_vault(vault);
        Ok(())
    })
    .await
}

/// Off the main thread: if a save is in progress, locking waits for it
/// without freezing the window.
#[tauri::command(async)]
pub fn lock_vault(state: State<'_, AppState>) {
    state.lock();
}

/// Prove the user knows the master password (re-derives the key from the file),
/// so an unattended unlocked window can't be used for sensitive actions.
fn verify_master(state: &AppState, password: &SecretString) -> CmdResult<()> {
    let path = with_vault(state, |v| Ok(v.path().to_path_buf()))?;
    match Vault::open(&path, password) {
        Ok(_) => Ok(()),
        Err(VaultError::WrongPassword | VaultError::EmptyPassword) => {
            Err(CmdError { kind: "wrong_password", message: "The master password is not correct.".into() })
        }
        Err(e) => Err(e.into()),
    }
}

#[tauri::command]
pub async fn upgrade_vault(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| Ok(v.upgrade_format(KdfParams::default())?))
    })
    .await
}

#[tauri::command(async)]
pub fn list_entries(state: State<'_, AppState>, query: String) -> CmdResult<Vec<EntryItem>> {
    with_vault(&state, |v| Ok(v.search(&query).into_iter().map(EntryItem::from).collect()))
}

#[tauri::command(async)]
pub fn get_entry(state: State<'_, AppState>, id: String) -> CmdResult<EntryDetail> {
    let id = parse_id(&id)?;
    with_vault(&state, |v| {
        let (summary, trash) = match v.entries().into_iter().find(|e| e.id == id) {
            Some(s) => (s, None),
            None => {
                let t = v.trash().into_iter().find(|t| t.summary.id == id).ok_or(VaultError::EntryNotFound(id))?;
                (t.summary.clone(), Some(t))
            }
        };
        Ok(EntryDetail {
            item: summary.into(),
            notes: v.notes(id)?.expose_secret().to_owned(),
            history_len: v.history_len(id)?,
            trashed: trash.is_some(),
            deleted: trash.as_ref().and_then(|t| t.deleted),
            from_group: trash.map(|t| t.from_group),
        })
    })
}

/// Explicit "show password" action: the only command that sends a password to the UI.
#[tauri::command(async)]
pub fn reveal_password(state: State<'_, AppState>, id: String) -> CmdResult<String> {
    let id = parse_id(&id)?;
    with_vault(&state, |v| Ok(v.password(id)?.expose_secret().to_owned()))
}

/// Copy a field to the clipboard without it passing through the webview.
/// Returns the number of seconds until the clipboard is cleared (0 = not on a timer).
#[tauri::command(async)]
pub fn copy_field(app: AppHandle, state: State<'_, AppState>, id: String, field: String) -> CmdResult<u64> {
    let id = parse_id(&id)?;
    let value: SecretString = with_vault(&state, |v| match field.as_str() {
        "password" => Ok(v.password(id)?),
        "username" | "url" => {
            let e = v.entries().into_iter().find(|e| e.id == id).ok_or(VaultError::EntryNotFound(id))?;
            Ok(SecretString::from(if field == "url" { e.url } else { e.username }))
        }
        _ => Err(CmdError::invalid("unknown field")),
    })?;
    copy_secret(&app, &state, value)
}

/// Put a value on the clipboard; returns seconds until it is cleared (0 = not on a timer).
fn copy_secret(app: &AppHandle, state: &AppState, value: SecretString) -> CmdResult<u64> {
    let secs = state.settings().clipboard_clear_seconds;
    let clear_after = (secs > 0).then(|| Duration::from_secs(secs.max(5)));
    state
        .clipboard
        .copy(app, value, clear_after)
        .map_err(|m| CmdError { kind: "error", message: format!("Clipboard unavailable: {m}") })?;
    Ok(if secs == 0 { 0 } else { secs.max(5) })
}

// ------------------------------------------------------------------ history (read-only)

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionDto {
    index: usize,
    modified: Option<i64>,
    title: String,
    username: String,
    url: String,
    tags: Vec<String>,
    notes: String,
    has_password: bool,
    changed: Vec<&'static str>,
}

/// Previous versions of an entry, newest first. Passwords are not included.
#[tauri::command(async)]
pub fn get_history(state: State<'_, AppState>, id: String) -> CmdResult<Vec<VersionDto>> {
    let id = parse_id(&id)?;
    with_vault(&state, |v| {
        Ok(v.history(id)?
            .into_iter()
            .map(|h| VersionDto {
                index: h.index,
                modified: h.modified,
                title: h.title,
                username: h.username,
                url: h.url,
                tags: h.tags,
                notes: h.notes.expose_secret().to_owned(),
                has_password: h.has_password,
                changed: h.changed,
            })
            .collect())
    })
}

/// Explicit "show" on an old version's password.
#[tauri::command(async)]
pub fn reveal_history_password(state: State<'_, AppState>, id: String, index: usize) -> CmdResult<String> {
    let id = parse_id(&id)?;
    with_vault(&state, |v| Ok(v.history_password(id, index)?.expose_secret().to_owned()))
}

/// Copy an old version's password without it passing through the webview.
#[tauri::command(async)]
pub fn copy_history_password(app: AppHandle, state: State<'_, AppState>, id: String, index: usize) -> CmdResult<u64> {
    let id = parse_id(&id)?;
    let value = with_vault(&state, |v| Ok(v.history_password(id, index)?))?;
    copy_secret(&app, &state, value)
}

// ------------------------------------------------------------------ editing

/// Entry fields from the edit form. `password: None` means "keep the current one".
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryInput {
    title: String,
    username: String,
    password: Option<String>,
    url: String,
    notes: String,
    tags: Vec<String>,
}

// Generous limits that no real entry reaches; they stop a misbehaving UI from
// bloating the vault or burning CPU.
const MAX_FIELD_CHARS: usize = 4096;
const MAX_URL_CHARS: usize = 8192;
const MAX_NOTES_BYTES: usize = 1024 * 1024;
const MAX_TAGS: usize = 100;
const MAX_TAG_CHARS: usize = 100;

fn check_input(input: &EntryInput) -> CmdResult<()> {
    let too_long = |s: &str, max: usize| s.chars().count() > max;
    if too_long(&input.title, MAX_FIELD_CHARS)
        || too_long(&input.username, MAX_FIELD_CHARS)
        || input.password.as_deref().is_some_and(|p| too_long(p, MAX_FIELD_CHARS))
    {
        return Err(CmdError::invalid(format!("Title, user name and password are limited to {MAX_FIELD_CHARS} characters.")));
    }
    if too_long(&input.url, MAX_URL_CHARS) {
        return Err(CmdError::invalid(format!("The URL is limited to {MAX_URL_CHARS} characters.")));
    }
    if input.notes.len() > MAX_NOTES_BYTES {
        return Err(CmdError::invalid("Notes are limited to 1 MB."));
    }
    if input.tags.len() > MAX_TAGS || input.tags.iter().any(|t| too_long(t, MAX_TAG_CHARS)) {
        return Err(CmdError::invalid(format!("Use at most {MAX_TAGS} tags of up to {MAX_TAG_CHARS} characters.")));
    }
    Ok(())
}

fn clean_tags(tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags.into_iter().map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()) {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(&t)) {
            out.push(t);
        }
    }
    out
}

fn require_title(title: &str) -> CmdResult<String> {
    let t = title.trim();
    if t.is_empty() {
        return Err(CmdError::invalid("Give the entry a title."));
    }
    Ok(t.to_owned())
}

/// Add an entry and save. Returns the new entry's id.
#[tauri::command]
pub async fn create_entry(app: AppHandle, input: EntryInput) -> CmdResult<String> {
    check_input(&input)?;
    let title = require_title(&input.title)?;
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| {
            let new = vault_core::NewEntry {
                title,
                username: input.username.trim().to_owned(),
                password: SecretString::from(input.password.unwrap_or_default()),
                url: input.url.trim().to_owned(),
                notes: SecretString::from(input.notes),
                tags: clean_tags(input.tags),
            };
            Ok(v.commit(|v| Ok(v.add_entry(new)))?.to_string())
        })
    })
    .await
}

/// Change an entry and save. The previous version goes into its history.
#[tauri::command]
pub async fn update_entry(app: AppHandle, id: String, input: EntryInput) -> CmdResult<()> {
    let id = parse_id(&id)?;
    check_input(&input)?;
    let title = require_title(&input.title)?;
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| {
            let update = vault_core::EntryUpdate {
                title: Some(title),
                username: Some(input.username.trim().to_owned()),
                password: input.password.map(SecretString::from),
                url: Some(input.url.trim().to_owned()),
                notes: Some(SecretString::from(input.notes)),
                tags: Some(clean_tags(input.tags)),
            };
            Ok(v.commit(|v| v.update_entry(id, update))?)
        })
    })
    .await
}

/// Move an entry to the recycle bin and save. Returns false if it was deleted
/// permanently instead (it was already in the bin, or the bin is turned off).
#[tauri::command]
pub async fn delete_entry(app: AppHandle, id: String) -> CmdResult<bool> {
    let id = parse_id(&id)?;
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| Ok(v.commit(|v| v.recycle_entry(id))?))
    })
    .await
}

#[tauri::command(async)]
pub fn list_trash(state: State<'_, AppState>) -> CmdResult<Vec<TrashItem>> {
    with_vault(&state, |v| {
        Ok(v.trash()
            .into_iter()
            .map(|t| TrashItem { item: t.summary.into(), deleted: t.deleted, from_group: t.from_group })
            .collect())
    })
}

/// Move an entry out of the recycle bin and save.
#[tauri::command]
pub async fn restore_entry(app: AppHandle, id: String) -> CmdResult<()> {
    let id = parse_id(&id)?;
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| Ok(v.commit(|v| v.restore_entry(id))?))
    })
    .await
}

/// Delete an entry for good (only allowed from the recycle bin) and save.
#[tauri::command]
pub async fn purge_entry(app: AppHandle, id: String) -> CmdResult<()> {
    let id = parse_id(&id)?;
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| {
            if !v.is_trashed(id)? {
                return Err(CmdError::invalid("Only entries in the Recycle Bin can be deleted permanently."));
            }
            Ok(v.commit(|v| v.delete_entry(id))?)
        })
    })
    .await
}

/// Permanently delete everything in the recycle bin and save. Returns the count.
#[tauri::command]
pub async fn empty_trash(app: AppHandle) -> CmdResult<usize> {
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| Ok(v.commit(|v| v.empty_recycle_bin())?))
    })
    .await
}

/// Copy an entry (password and notes included, favorite star left off) and
/// save. The copy's title gets " (copy)". Returns the new entry's id.
#[tauri::command]
pub async fn duplicate_entry(app: AppHandle, id: String) -> CmdResult<String> {
    let id = parse_id(&id)?;
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| {
            let e = v.entries().into_iter().find(|e| e.id == id).ok_or(VaultError::EntryNotFound(id))?;
            let new = vault_core::NewEntry {
                title: format!("{} (copy)", e.title),
                username: e.username,
                password: v.password(id)?,
                url: e.url,
                notes: v.notes(id)?,
                tags: e.tags.into_iter().filter(|t| !is_favorite_tag(t)).collect(),
            };
            Ok(v.commit(|v| Ok(v.add_entry(new)))?.to_string())
        })
    })
    .await
}

// ------------------------------------------------------------------ settings

/// What the Settings page can change.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    auto_lock_minutes: u64,
    clipboard_clear_seconds: u64,
    theme: String,
    check_updates: bool,
}

/// 0 means "never" for both.
pub const AUTO_LOCK_RANGE: std::ops::RangeInclusive<u64> = 1..=120;
pub const CLIPBOARD_RANGE: std::ops::RangeInclusive<u64> = 5..=300;
const NEVER: u64 = 0;

#[tauri::command(async)]
pub fn get_settings(state: State<'_, AppState>) -> SettingsDto {
    let s = state.settings();
    SettingsDto {
        auto_lock_minutes: s.auto_lock_minutes,
        clipboard_clear_seconds: s.clipboard_clear_seconds,
        theme: s.theme.clone(),
        check_updates: s.check_updates,
    }
}

#[tauri::command(async)]
pub fn set_settings(app: AppHandle, state: State<'_, AppState>, settings: SettingsDto) -> CmdResult<()> {
    if settings.auto_lock_minutes != NEVER && !AUTO_LOCK_RANGE.contains(&settings.auto_lock_minutes) {
        return Err(CmdError::invalid("Auto-lock must be between 1 and 120 minutes, or never."));
    }
    if settings.clipboard_clear_seconds != NEVER && !CLIPBOARD_RANGE.contains(&settings.clipboard_clear_seconds) {
        return Err(CmdError::invalid("Clipboard clearing must be between 5 and 300 seconds, or never."));
    }
    if !matches!(settings.theme.as_str(), "system" | "light" | "dark") {
        return Err(CmdError::invalid("Unknown theme."));
    }
    state.touch();
    let mut s = state.settings();
    s.auto_lock_minutes = settings.auto_lock_minutes;
    s.clipboard_clear_seconds = settings.clipboard_clear_seconds;
    s.theme = settings.theme;
    s.check_updates = settings.check_updates;
    settings::save(&app, &s);
    Ok(())
}

/// Change the master password. The current one is checked against the vault
/// file first, so an unattended unlocked window can't be used to take over the vault.
#[tauri::command]
pub async fn change_master_password(app: AppHandle, current: String, new: String) -> CmdResult<()> {
    let current = SecretString::from(current);
    let new = SecretString::from(new);
    if new.expose_secret().chars().count() < MIN_MASTER_LEN {
        return Err(CmdError::invalid(format!("Use a new master password of at least {MIN_MASTER_LEN} characters.")));
    }
    if new.expose_secret() == current.expose_secret() {
        return Err(CmdError::invalid("The new password is the same as the current one."));
    }
    blocking(move || {
        let state = app.state::<AppState>();
        verify_master(&state, &current).map_err(|e| match e.kind {
            "wrong_password" => CmdError { kind: e.kind, message: "The current password is not correct.".into() },
            _ => e,
        })?;
        with_vault(&state, |v| Ok(v.change_master_password(&new)?))
    })
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratorInput {
    length: usize,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Generated {
    password: String,
    bits: f64,
}

/// Generate a password for the edit form (OS random generator, in Rust).
#[tauri::command(async)]
pub fn generate_password(state: State<'_, AppState>, spec: GeneratorInput) -> CmdResult<Generated> {
    state.touch();
    let spec = vault_core::PasswordSpec {
        length: spec.length,
        lowercase: spec.lowercase,
        uppercase: spec.uppercase,
        digits: spec.digits,
        symbols: spec.symbols,
        exclude_ambiguous: spec.exclude_ambiguous,
    };
    let password = vault_core::generate_password(&spec)?;
    Ok(Generated { password: password.expose_secret().to_owned(), bits: spec.entropy_bits() })
}

// ------------------------------------------------------------------ import / export

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreviewRow {
    title: String,
    username: String,
    url: String,
    has_password: bool,
    has_otp: bool,
    duplicate: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    format: &'static str,
    rows: Vec<ImportPreviewRow>,
    duplicates: usize,
    /// Rows in the file with nothing to import (blank, cards, identities).
    skipped: usize,
}

/// "Choose CSV file..." in Import. Returns the chosen path, or null if cancelled.
#[tauri::command]
pub async fn pick_import_file(app: AppHandle) -> CmdResult<Option<String>> {
    blocking(move || {
        let picked = file_dialog(&app)
            .set_title("Choose a CSV export to import")
            .add_filter("CSV file", &["csv"])
            .blocking_pick_file();
        Ok(into_path(picked).map(|p| approve(&app, Purpose::Import, p)))
    })
    .await
}

/// Read a CSV export and keep it in Rust; the UI gets a preview without passwords.
#[tauri::command]
pub async fn import_preview(app: AppHandle, path: String) -> CmdResult<ImportPreview> {
    let path = PathBuf::from(path);
    blocking(move || {
        let state = app.state::<AppState>();
        if !state.is_approved(Purpose::Import, &path) {
            return Err(CmdError::invalid("Choose the file to import first."));
        }
        let bytes = zeroize::Zeroizing::new(vault_core::read_capped(&path, vault_core::MAX_IMPORT_BYTES as u64)?);
        let parsed = vault_core::parse_import_csv(&bytes)?;

        // Hold the vault lock until the rows are stored, so a lock in between
        // can't leave imported passwords in memory.
        state.touch();
        let guard = state.vault();
        let v = guard.as_ref().ok_or_else(CmdError::locked)?;
        let mut finder = v.duplicate_finder();
        let rows: Vec<ImportPreviewRow> = parsed
            .rows
            .iter()
            .map(|r| {
                let duplicate = finder.is_duplicate(r);
                finder.add(r);
                ImportPreviewRow {
                    title: r.title.clone(),
                    username: r.username.clone(),
                    url: r.url.clone(),
                    has_password: !r.password.expose_secret().is_empty(),
                    has_otp: r.otp.is_some(),
                    duplicate,
                }
            })
            .collect();
        *state.pending_import() = Some(parsed.rows);
        drop(guard);
        let duplicates = rows.iter().filter(|r| r.duplicate).count();
        Ok(ImportPreview { format: parsed.format.label(), rows, duplicates, skipped: parsed.skipped })
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    added: usize,
    skipped_duplicates: usize,
}

/// Add the previewed rows and save (one step: all or nothing).
#[tauri::command]
pub async fn import_commit(app: AppHandle, skip_duplicates: bool) -> CmdResult<ImportResult> {
    blocking(move || {
        let state = app.state::<AppState>();
        let rows = state.pending_import().take().ok_or_else(|| CmdError::invalid("Choose a file to import first."))?;
        with_vault(&state, |v| {
            // Same rule as the preview: rows matching the vault or an earlier row.
            let mut finder = v.duplicate_finder();
            let mut keep = Vec::with_capacity(rows.len());
            let mut skipped_duplicates = 0;
            for r in rows {
                let duplicate = finder.is_duplicate(&r);
                finder.add(&r);
                if skip_duplicates && duplicate {
                    skipped_duplicates += 1;
                } else {
                    keep.push(r);
                }
            }
            let added = v.commit(|v| Ok(v.import_rows(keep)))?;
            Ok(ImportResult { added, skipped_duplicates })
        })
    })
    .await
}

#[tauri::command(async)]
pub fn import_cancel(state: State<'_, AppState>) {
    state.pending_import().take();
}

fn export_format(name: &str) -> CmdResult<vault_core::ExportFormat> {
    match name {
        "keepassxc" => Ok(vault_core::ExportFormat::KeePassXc),
        "bitwarden" => Ok(vault_core::ExportFormat::Bitwarden),
        "chrome" => Ok(vault_core::ExportFormat::Chrome),
        _ => Err(CmdError::invalid("Unknown export format.")),
    }
}

/// "Export..." Save dialog. The OS dialog asks before replacing a file.
/// Returns the chosen path, or null if cancelled.
#[tauri::command]
pub async fn pick_export_file(app: AppHandle, format: String) -> CmdResult<Option<String>> {
    export_format(&format)?;
    blocking(move || {
        let picked = file_dialog(&app)
            .set_title("Save the export")
            .add_filter("CSV file", &["csv"])
            .set_file_name(format!("vault-export-{format}.csv"))
            .blocking_save_file();
        let picked = into_path(picked).map(|p| with_extension_if_missing(p, "csv"));
        Ok(picked.map(|p| approve(&app, Purpose::Export, p)))
    })
    .await
}

/// Write all entries (not the Recycle Bin) to an unencrypted CSV file. Returns the count.
/// Needs the master password, and a path from `pick_export_file` (usable once).
#[tauri::command]
pub async fn export_csv(app: AppHandle, path: String, format: String, password: String) -> CmdResult<usize> {
    let format = export_format(&format)?;
    let password = SecretString::from(password);
    let path = PathBuf::from(path);
    blocking(move || {
        let state = app.state::<AppState>();
        verify_master(&state, &password)?;
        if !state.take_approval(Purpose::Export, &path) {
            return Err(CmdError::invalid("Choose where to save the export first."));
        }
        let (bytes, count) = with_vault(&state, |v| Ok(v.export_csv(format)?))?;
        write_private(&path, &bytes).map_err(VaultError::from)?;
        Ok(count)
    })
    .await
}

/// Create the file readable by the current user only where the OS supports it.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}
// ------------------------------------------------------------------ password health

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthDto {
    id: String,
    /// zxcvbn 0-4; null when there is no password.
    score: Option<u8>,
    reused_with: Vec<String>,
    age_days: Option<i64>,
    /// Any of "weak", "reused", "old", "empty".
    issues: Vec<&'static str>,
}

/// Weak / reused / old / missing passwords, worked out in Rust. No passwords
/// are returned, only scores and the ids of entries that share a password.
#[tauri::command]
pub async fn get_password_health(app: AppHandle) -> CmdResult<Vec<HealthDto>> {
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| {
            Ok(v.password_health()
                .into_iter()
                .map(|h| {
                    let mut issues = Vec::new();
                    if h.is_empty() {
                        issues.push("empty");
                    }
                    if h.is_weak() {
                        issues.push("weak");
                    }
                    if h.is_reused() {
                        issues.push("reused");
                    }
                    if h.is_old() {
                        issues.push("old");
                    }
                    HealthDto {
                        id: h.id.to_string(),
                        score: h.score,
                        reused_with: h.reused_with.iter().map(ToString::to_string).collect(),
                        age_days: h.age_days,
                        issues,
                    }
                })
                .collect())
        })
    })
    .await
}
// ------------------------------------------------------------------ favorites / links

/// Favorites are a normal KeePass tag, so they carry over to KeePassXC & co.
pub const FAVORITE_TAG: &str = "favorite";

fn is_favorite_tag(t: &str) -> bool {
    t.eq_ignore_ascii_case(FAVORITE_TAG)
}

/// Star / un-star an entry and save. Returns the new state.
#[tauri::command]
pub async fn toggle_favorite(app: AppHandle, id: String) -> CmdResult<bool> {
    let id = parse_id(&id)?;
    blocking(move || {
        let state = app.state::<AppState>();
        with_vault(&state, |v| {
            let summary = v
                .entries()
                .into_iter()
                .find(|e| e.id == id)
                .ok_or(VaultError::EntryNotFound(id))?;
            let was = summary.tags.iter().any(|t| is_favorite_tag(t));
            let mut tags: Vec<String> = summary.tags.into_iter().filter(|t| !is_favorite_tag(t)).collect();
            if !was {
                tags.push(FAVORITE_TAG.to_owned());
            }
            let update = vault_core::EntryUpdate { tags: Some(tags), ..Default::default() };
            v.commit(|v| v.update_entry(id, update))?;
            Ok(!was)
        })
    })
    .await
}

/// Turn a stored URL into something safe to hand to the browser:
/// only http(s); bare host names get https://. Anything else is refused,
/// so an entry can't launch `file:`, `javascript:` or custom-protocol links.
fn safe_web_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let url = if lower.starts_with("https://") || lower.starts_with("http://") {
        s.to_owned()
    } else if s.contains("://") || (lower.contains(':') && !lower.split(':').next()?.contains('.')) {
        // Another scheme ("ftp://", "javascript:", "C:\..."). A colon after a dotted
        // host is a port ("example.com:8443"), which is fine.
        return None;
    } else {
        format!("https://{s}")
    };
    // Must have a host after the scheme.
    let host = url.split("://").nth(1)?.split(['/', '?', '#']).next()?;
    if host.is_empty() { None } else { Some(url) }
}

/// Open the entry's URL in the default browser. The URL comes from the vault
/// (not from the webview), and only http(s) is allowed.
#[tauri::command(async)]
pub fn open_url(app: AppHandle, state: State<'_, AppState>, id: String) -> CmdResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let id = parse_id(&id)?;
    let url = with_vault(&state, |v| {
        let e = v.entries().into_iter().find(|e| e.id == id).ok_or(VaultError::EntryNotFound(id))?;
        safe_web_url(&e.url).ok_or_else(|| CmdError::invalid("Only web links (http/https) can be opened."))
    })?;
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| CmdError { kind: "error", message: format!("Could not open the browser: {e}") })
}

#[cfg(test)]
mod tests {
    use super::safe_web_url;

    #[test]
    fn web_urls_are_allowed_others_refused() {
        assert_eq!(safe_web_url("https://github.com").as_deref(), Some("https://github.com"));
        assert_eq!(safe_web_url("http://192.168.1.1").as_deref(), Some("http://192.168.1.1"));
        assert_eq!(safe_web_url("www.example.com/login").as_deref(), Some("https://www.example.com/login"));
        assert_eq!(safe_web_url("example.com:8443/x").as_deref(), Some("https://example.com:8443/x"));
        for bad in [
            "",
            "javascript:alert(1)",
            "file:///C:/Windows/System32/calc.exe",
            "ms-settings:privacy",
            "ftp://example.com",
            "https://",
            "https:// spaced.example.com",
            "C:\\Windows\\notepad.exe",
        ] {
            assert_eq!(safe_web_url(bad), None, "{bad:?} should be refused");
        }
    }
}

/// Keyboard/mouse activity from the UI, to postpone auto-lock.
#[tauri::command(async)]
pub fn touch(state: State<'_, AppState>) {
    state.touch();
}

// ------------------------------------------------------------------ version / updates

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    version: String,
    portable: bool,
    releases_url: String,
}

#[tauri::command]
pub fn get_app_info(app: AppHandle, paths: State<'_, AppPaths>) -> AppInfo {
    AppInfo {
        version: app.package_info().version.to_string(),
        portable: paths.portable,
        releases_url: updates::releases_page(),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `force: true` = the user clicked "Check now". Otherwise this only goes
/// online if the user turned on automatic checks and the last check was over a
/// week ago; it returns `None` without any network access in every other case.
#[tauri::command]
pub async fn check_for_updates(app: AppHandle, force: bool) -> CmdResult<Option<updates::UpdateInfo>> {
    let (enabled, last) = {
        let state = app.state::<AppState>();
        let s = state.settings();
        (s.check_updates, s.last_update_check)
    };
    let due = last.is_none_or(|t| unix_now() - t >= updates::AUTO_CHECK_EVERY_SECS);
    if !force && !(enabled && due) {
        return Ok(None);
    }
    let current = app.package_info().version.to_string();
    let app2 = app.clone();
    blocking(move || {
        let info = updates::fetch_latest(&current).map_err(|m| CmdError { kind: "error", message: m })?;
        let state = app2.state::<AppState>();
        let mut s = state.settings();
        s.last_update_check = Some(unix_now());
        settings::save(&app2, &s);
        Ok(Some(info))
    })
    .await
}

/// Open a release page of this project in the browser (nothing else).
#[tauri::command(async)]
pub fn open_release_page(app: AppHandle, url: String) -> CmdResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let Some(url) = updates::release_url(&url) else {
        return Err(CmdError::invalid("Not a release page of this project."));
    };
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| CmdError { kind: "error", message: format!("Could not open the browser: {e}") })
}