//! CSV import (Bitwarden, 1Password, Chrome / Edge, KeePassXC) and export.
//!
//! Parsing and writing happen here; passwords stay in [`SecretString`]s and the
//! exported bytes are wiped from memory once written.

use std::collections::{HashMap, HashSet};

use keepass::db::{EntryId, fields};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{
    error::{Result, VaultError},
    vault::{NewEntry, Vault},
};

/// KeePassXC keeps one-time-password (TOTP) setup in this field.
pub const OTP_FIELD: &str = "otp";
/// Favorites are stored as this tag (same as the app).
const FAVORITE_TAG: &str = "favorite";
/// Refuse absurdly large files rather than run out of memory.
pub const MAX_IMPORT_BYTES: usize = 50 * 1024 * 1024;

/// Where a CSV file came from, worked out from its header row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvFormat {
    /// Bitwarden "File > Export vault > .csv".
    Bitwarden,
    /// 1Password 7 / 8 CSV export.
    OnePassword,
    /// Chrome, Edge and other Chromium browsers ("Export passwords").
    Chrome,
    /// KeePassXC CSV export (also what this app exports by default).
    KeePassXc,
}

impl CsvFormat {
    /// Name to show the user.
    pub fn label(self) -> &'static str {
        match self {
            CsvFormat::Bitwarden => "Bitwarden",
            CsvFormat::OnePassword => "1Password",
            CsvFormat::Chrome => "Chrome / Edge",
            CsvFormat::KeePassXc => "KeePassXC / Offline Vault",
        }
    }
}

/// One entry read from a CSV file, not yet added to the vault.
#[derive(Debug)]
pub struct ImportRow {
    /// Title.
    pub title: String,
    /// User name.
    pub username: String,
    /// Password.
    pub password: SecretString,
    /// URL.
    pub url: String,
    /// Notes.
    pub notes: SecretString,
    /// Tags (folder names become tags).
    pub tags: Vec<String>,
    /// One-time-password setup (an `otpauth://` URI), if the file had one.
    pub otp: Option<SecretString>,
}

/// The result of reading an import file.
#[derive(Debug)]
pub struct ParsedCsv {
    /// Detected source.
    pub format: CsvFormat,
    /// Entries found.
    pub rows: Vec<ImportRow>,
    /// Rows left out (blank, or a type with nothing to import such as an empty card).
    pub skipped: usize,
}

/// Read a CSV export from another password manager.
pub fn parse_import_csv(bytes: &[u8]) -> Result<ParsedCsv> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(VaultError::Import("the file is too large (over 50 MB)".into()));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| VaultError::Import("the file is not UTF-8 text; export it again as CSV".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
    let headers: Vec<String> = reader
        .headers()
        .map_err(|e| VaultError::Import(format!("could not read the header row ({e})")))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let col: HashMap<&str, usize> = headers.iter().enumerate().map(|(i, h)| (h.as_str(), i)).collect();
    let has = |k: &str| col.contains_key(k);

    let format = if has("login_password") || has("login_username") {
        CsvFormat::Bitwarden
    } else if has("group") && has("title") && has("password") {
        CsvFormat::KeePassXc
    } else if has("title") && has("password") && (has("url") || has("website") || has("otpauth")) {
        CsvFormat::OnePassword
    } else if has("name") && has("url") && has("password") {
        CsvFormat::Chrome
    } else {
        return Err(VaultError::Import(format!(
            "these columns weren't recognised: {}. Supported: Bitwarden, 1Password, Chrome / Edge and KeePassXC CSV exports",
            headers.join(", ")
        )));
    };

    let mut rows = Vec::new();
    let mut skipped = 0;
    for record in reader.records() {
        let record = record.map_err(|e| VaultError::Import(format!("line {}: {e}", e.position().map_or(0, |p| p.line()))))?;
        // Cells are copied into Zeroizing strings and wiped when dropped.
        let get = |name: &str| -> Zeroizing<String> {
            Zeroizing::new(col.get(name).and_then(|&i| record.get(i)).unwrap_or("").to_owned())
        };
        let row = match format {
            CsvFormat::Bitwarden => bitwarden_row(&get),
            CsvFormat::OnePassword => one_password_row(&get),
            CsvFormat::Chrome => chrome_row(&get),
            CsvFormat::KeePassXc => keepassxc_row(&get),
        };
        match row {
            Some(r) => rows.push(r),
            None => skipped += 1,
        }
    }
    Ok(ParsedCsv { format, rows, skipped })
}

type Get<'a> = dyn Fn(&str) -> Zeroizing<String> + 'a;

fn bitwarden_row(get: &Get<'_>) -> Option<ImportRow> {
    let kind = get("type").trim().to_ascii_lowercase();
    if !kind.is_empty() && kind != "login" && kind != "note" {
        return None; // cards / identities have no fields we can place yet
    }
    let mut notes = get("notes").to_string();
    let extra = get("fields");
    if !extra.trim().is_empty() {
        append(&mut notes, &format!("Custom fields (from Bitwarden):\n{}", extra.trim()));
    }
    // A folder path like "Work/Email" becomes the tag "Email".
    let mut tags: Vec<String> = split_tags(&get("folder"), &['/']).pop().into_iter().collect();
    if is_true(&get("favorite")) {
        tags.push(FAVORITE_TAG.into());
    }
    make_row(&get("name"), &get("login_username"), &get("login_password"), &first_url(&get("login_uri")), notes, tags, &get("login_totp"))
}

fn one_password_row(get: &Get<'_>) -> Option<ImportRow> {
    let url = if get("url").is_empty() { get("website") } else { get("url") };
    let mut tags = split_tags(&get("tags"), &[';', ',']);
    if is_true(&get("favorite")) {
        tags.push(FAVORITE_TAG.into());
    }
    if is_true(&get("archived")) {
        tags.push("archived".into());
    }
    make_row(&get("title"), &get("username"), &get("password"), &url, get("notes").to_string(), tags, &get("otpauth"))
}

fn chrome_row(get: &Get<'_>) -> Option<ImportRow> {
    let url = get("url");
    let title = if get("name").trim().is_empty() { host(&url).to_owned() } else { get("name").to_string() };
    let notes = if get("note").is_empty() { get("notes").to_string() } else { get("note").to_string() };
    make_row(&title, &get("username"), &get("password"), &url, notes, Vec::new(), "")
}

fn keepassxc_row(get: &Get<'_>) -> Option<ImportRow> {
    // "Root/Email/Work" -> tag "Work"; the top-level group adds no tag.
    let mut tags = split_tags(&get("tags"), &[';', ',']);
    let group = get("group");
    let parts: Vec<&str> = group.split('/').map(str::trim).filter(|p| !p.is_empty()).collect();
    if parts.len() > 1
        && let Some(last) = parts.last()
        && !tags.iter().any(|t| t.eq_ignore_ascii_case(last))
    {
        tags.push((*last).to_owned());
    }
    let otp = if get("totp").is_empty() { get("otp") } else { get("totp") };
    make_row(&get("title"), &get("username"), &get("password"), &get("url"), get("notes").to_string(), tags, &otp)
}

fn make_row(title: &str, username: &str, password: &str, url: &str, notes: String, tags: Vec<String>, otp: &str) -> Option<ImportRow> {
    let (title, username, url) = (title.trim(), username.trim(), url.trim());
    if title.is_empty() && username.is_empty() && password.is_empty() && url.is_empty() && notes.trim().is_empty() {
        return None;
    }
    let title = if title.is_empty() { if host(url).is_empty() { "(untitled)" } else { host(url) } } else { title };
    let mut clean: Vec<String> = Vec::new();
    for t in tags.into_iter().map(|t| t.trim().to_owned()).filter(|t| !t.is_empty()) {
        if !clean.iter().any(|c| c.eq_ignore_ascii_case(&t)) {
            clean.push(t);
        }
    }
    Some(ImportRow {
        title: title.to_owned(),
        username: username.to_owned(),
        password: SecretString::from(password.to_owned()),
        url: url.to_owned(),
        notes: SecretString::from(notes),
        tags: clean,
        otp: otp_uri(otp.trim(), title),
    })
}

/// KeePassXC expects an `otpauth://` URI; a bare base32 secret is wrapped in one.
fn otp_uri(raw: &str, title: &str) -> Option<SecretString> {
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    // Full URIs (and Bitwarden's Steam Guard `steam://` form) are kept as they are.
    if lower.starts_with("otpauth://") || lower.starts_with("steam://") {
        return Some(SecretString::from(raw.to_owned()));
    }
    // Base32 only: anything else could break the URI, so drop it.
    let secret: String = raw.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '=').collect();
    if secret.is_empty() {
        return None;
    }
    let label: String = title.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    Some(SecretString::from(format!("otpauth://totp/{}?secret={secret}", if label.is_empty() { "imported" } else { &label })))
}

fn append(notes: &mut String, extra: &str) {
    if !notes.trim().is_empty() {
        notes.push_str("\n\n");
    }
    notes.push_str(extra);
}

fn split_tags(s: &str, seps: &[char]) -> Vec<String> {
    s.split(seps).map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned).collect()
}

fn is_true(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

/// Bitwarden puts several URIs in one cell, comma-separated; keep the first.
fn first_url(s: &str) -> String {
    s.split(',').map(str::trim).find(|u| !u.is_empty()).unwrap_or("").to_owned()
}

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#', ':']).next().unwrap_or("").trim_start_matches("www.")
}

// ------------------------------------------------------------------ vault side

/// Export layouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// KeePassXC column layout plus Tags (re-imports here and into KeePassXC).
    KeePassXc,
    /// Bitwarden's CSV import layout.
    Bitwarden,
    /// Chrome / Edge "Import passwords" layout.
    Chrome,
}

/// Finds rows that look like entries already in the vault (same user name and
/// the same title or site). Built once, so checking a large import is linear.
#[derive(Debug, Default)]
pub struct DuplicateFinder {
    by_title: HashSet<(String, String)>,
    by_site: HashSet<(String, String)>,
}

impl DuplicateFinder {
    fn keys(username: &str, title: &str, url: &str) -> ((String, String), Option<(String, String)>) {
        let user = username.to_lowercase();
        let site = host(url).to_lowercase();
        let by_site = (!site.is_empty()).then(|| (user.clone(), site));
        ((user, title.to_lowercase()), by_site)
    }

    fn insert(&mut self, username: &str, title: &str, url: &str) {
        let (t, s) = Self::keys(username, title, url);
        self.by_title.insert(t);
        if let Some(s) = s {
            self.by_site.insert(s);
        }
    }

    /// Whether `row` matches an entry seen so far.
    pub fn is_duplicate(&self, row: &ImportRow) -> bool {
        let (t, s) = Self::keys(&row.username, &row.title, &row.url);
        self.by_title.contains(&t) || s.is_some_and(|s| self.by_site.contains(&s))
    }

    /// Remember `row` too, so repeats inside the same import file are caught.
    pub fn add(&mut self, row: &ImportRow) {
        self.insert(&row.username, &row.title, &row.url);
    }
}

impl Vault {
    /// A [`DuplicateFinder`] loaded with every entry outside the recycle bin.
    pub fn duplicate_finder(&self) -> DuplicateFinder {
        let mut finder = DuplicateFinder::default();
        for e in self.entries() {
            finder.insert(&e.username, &e.title, &e.url);
        }
        finder
    }

    /// Whether the vault already has an entry that looks like `row`:
    /// same user name and the same title or the same site. For many rows,
    /// use [`Vault::duplicate_finder`] instead.
    pub fn is_duplicate(&self, row: &ImportRow) -> bool {
        self.duplicate_finder().is_duplicate(row)
    }

    /// Add imported rows to the top-level group. Returns how many were added.
    pub fn import_rows(&mut self, rows: Vec<ImportRow>) -> usize {
        let mut added = 0;
        for row in rows {
            let otp = row.otp;
            let id = self.add_entry(NewEntry {
                title: row.title,
                username: row.username,
                password: row.password,
                url: row.url,
                notes: row.notes,
                tags: row.tags,
            });
            if let Some(otp) = otp {
                self.set_protected_field(id, OTP_FIELD, &otp);
            }
            added += 1;
        }
        added
    }

    /// Write every entry outside the recycle bin as CSV. The buffer is wiped on drop.
    pub fn export_csv(&self, format: ExportFormat) -> Result<(Zeroizing<Vec<u8>>, usize)> {
        let summaries = self.entries();
        let mut w = csv::Writer::from_writer(Vec::new());
        let header: &[&str] = match format {
            ExportFormat::KeePassXc => &["Group", "Title", "Username", "Password", "URL", "Notes", "TOTP", "Tags", "Last Modified", "Created"],
            ExportFormat::Bitwarden => &["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"],
            ExportFormat::Chrome => &["name", "url", "username", "password", "note"],
        };
        w.write_record(header).map_err(csv_err)?;

        let mut failed = None;
        let mut i = 0;
        self.for_each_entry(|e| {
            let s = &summaries[i];
            i += 1;
            let field = |k: &str| Zeroizing::new(e.get(k).unwrap_or_default().to_owned());
            let (pw, notes, otp) = (field(fields::PASSWORD), field(fields::NOTES), field(OTP_FIELD));
            let tags: Vec<&str> = s.tags.iter().map(String::as_str).filter(|t| !t.eq_ignore_ascii_case(FAVORITE_TAG)).collect();
            let fav = s.tags.iter().any(|t| t.eq_ignore_ascii_case(FAVORITE_TAG));
            let time = |t: Option<i64>| t.map(|t| t.to_string()).unwrap_or_default();
            let result = match format {
                ExportFormat::KeePassXc => w.write_record([
                    s.group.as_str(), &s.title, &s.username, &pw, &s.url, &notes, &otp,
                    &tags.join(","), &time(s.modified), &time(s.created),
                ]),
                ExportFormat::Bitwarden => w.write_record([
                    tags.first().copied().unwrap_or(""), if fav { "1" } else { "" }, "login", &s.title, &notes, "", "0",
                    &s.url, &s.username, &pw, &otp,
                ]),
                ExportFormat::Chrome => w.write_record([s.title.as_str(), &s.url, &s.username, &pw, &notes]),
            };
            if let Err(err) = result
                && failed.is_none()
            {
                failed = Some(err);
            }
        });
        if let Some(err) = failed {
            return Err(csv_err(err));
        }
        let bytes = w.into_inner().map_err(|e| VaultError::Save(e.to_string()))?;
        Ok((Zeroizing::new(bytes), summaries.len()))
    }

    fn set_protected_field(&mut self, id: crate::Uuid, name: &str, value: &SecretString) {
        if let Some(mut e) = self.db_mut().entry_mut(EntryId::from_uuid(id)) {
            e.set_protected(name, value.expose_secret());
        }
    }
}

fn csv_err(e: csv::Error) -> VaultError {
    VaultError::Save(format!("could not write CSV: {e}"))
}
