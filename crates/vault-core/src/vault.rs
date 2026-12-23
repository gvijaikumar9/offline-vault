use std::{
    fmt,
    path::{Path, PathBuf},
};

use keepass::{
    Database, DatabaseKey, DatabaseVersion,
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, OuterCipherConfig},
    db::{Entry, EntryId, EntryRef, GroupId, History, Times, fields},
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use crate::{
    error::{Result, VaultError},
    kdf::KdfParams,
    storage,
};

/// Default number of rotating backups kept next to the vault file.
const DEFAULT_BACKUPS: usize = 3;
/// Default number of previous versions kept per entry (KeePass default is 10).
const DEFAULT_HISTORY_MAX: usize = 10;
/// Largest vault file this engine will load (attachments can make vaults big).
pub const MAX_VAULT_BYTES: u64 = 512 * 1024 * 1024;

/// Fingerprint of the file contents last read or written by this app.
type DiskStamp = Vec<u8>;

fn stamp(bytes: &[u8]) -> DiskStamp {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).to_vec()
}

/// An entry as shown in a list. Never contains the password or notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    /// Stable entry id (the KeePass UUID).
    pub id: Uuid,
    /// Title.
    pub title: String,
    /// User name.
    pub username: String,
    /// URL.
    pub url: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Name of the group (folder) the entry is in.
    pub group: String,
    /// Whether the password field is non-empty (the password itself is not included).
    pub has_password: bool,
    /// When the entry was created, as Unix seconds (UTC), if recorded.
    pub created: Option<i64>,
    /// When the entry was last changed, as Unix seconds (UTC), if recorded.
    pub modified: Option<i64>,
}

/// An entry in the recycle bin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashedEntry {
    /// The entry itself.
    pub summary: EntrySummary,
    /// When it was moved to the recycle bin, as Unix seconds (UTC), if recorded.
    pub deleted: Option<i64>,
    /// Name of the group it came from (where Restore puts it back).
    pub from_group: String,
}

/// A previous version of an entry (read-only).
#[derive(Debug, Clone)]
pub struct EntryVersion {
    /// Position in the stored history; pass it to [`Vault::history_password`].
    pub index: usize,
    /// When this version was saved (its last-modified time), as Unix seconds (UTC).
    pub modified: Option<i64>,
    /// Title.
    pub title: String,
    /// User name.
    pub username: String,
    /// URL.
    pub url: String,
    /// Tags.
    pub tags: Vec<String>,
    /// Notes.
    pub notes: SecretString,
    /// Whether the password was non-empty (the password itself is not included).
    pub has_password: bool,
    /// Fields that differ from the version that replaced it:
    /// any of "title", "username", "password", "url", "notes", "tags".
    pub changed: Vec<&'static str>,
}

/// KeePass's built-in "trash can" icon, so KeePassXC shows the bin the same way.
const RECYCLE_BIN_ICON: usize = 43;

/// Fields for a new entry.
pub struct NewEntry {
    /// Title.
    pub title: String,
    /// User name.
    pub username: String,
    /// Password (stored as a protected field).
    pub password: SecretString,
    /// URL.
    pub url: String,
    /// Notes (stored as a protected field).
    pub notes: SecretString,
    /// Tags.
    pub tags: Vec<String>,
}

/// Changes to an existing entry. `None` leaves a field unchanged.
#[derive(Default)]
pub struct EntryUpdate {
    /// New title.
    pub title: Option<String>,
    /// New user name.
    pub username: Option<String>,
    /// New password.
    pub password: Option<SecretString>,
    /// New URL.
    pub url: Option<String>,
    /// New notes.
    pub notes: Option<SecretString>,
    /// New tag list (replaces the old one).
    pub tags: Option<Vec<String>>,
}

/// An unlocked vault. Dropping it wipes the master key from memory.
pub struct Vault {
    path: PathBuf,
    db: Database,
    // DatabaseKey zeroizes its password on drop.
    key: DatabaseKey,
    backups: usize,
    verify_on_save: bool,
    dirty: bool,
    /// What the file looked like when we last read or wrote it; a save refuses
    /// to overwrite a file another program has changed since.
    on_disk: Option<DiskStamp>,
}

impl fmt::Debug for Vault {
    // Deliberately prints no entry data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("entries", &self.db.num_entries())
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Create a new, empty vault file. Fails if `path` already exists.
    pub fn create(path: impl AsRef<Path>, password: &SecretString, kdf: KdfParams) -> Result<Vault> {
        let path = path.as_ref().to_path_buf();
        kdf.validate()?;
        let key = make_key(password)?;
        if path.exists() {
            return Err(VaultError::AlreadyExists(path));
        }

        let mut config = DatabaseConfig::default();
        config.outer_cipher_config = OuterCipherConfig::ChaCha20;
        config.inner_cipher_config = InnerCipherConfig::ChaCha20;
        config.compression_config = CompressionConfig::GZip;
        config.kdf_config = kdf.to_kdbx();

        let mut db = Database::with_config(config);
        db.root_mut().name = "Vault".into();
        db.meta.database_name = Some("Vault".into());
        db.meta.history_max_items = Some(DEFAULT_HISTORY_MAX as isize);

        let mut vault = Vault {
            path,
            db,
            key,
            backups: DEFAULT_BACKUPS,
            verify_on_save: true,
            dirty: true,
            on_disk: None,
        };
        let buf = vault.encrypt()?;
        // Never replace a file that appeared since the check above.
        storage::write_new(&vault.path, &buf).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => VaultError::AlreadyExists(vault.path.clone()),
            _ => VaultError::Io(e),
        })?;
        vault.on_disk = Some(stamp(&buf));
        vault.dirty = false;
        Ok(vault)
    }

    /// Open and decrypt an existing vault (any KDBX file).
    pub fn open(path: impl AsRef<Path>, password: &SecretString) -> Result<Vault> {
        let path = path.as_ref().to_path_buf();
        let key = make_key(password)?;
        let bytes = read_capped(&path, MAX_VAULT_BYTES)?;
        crate::header::check_kdf_cost(&bytes)?;
        let db = Database::parse(&bytes, key.clone())?;
        Ok(Vault {
            path,
            db,
            key,
            backups: DEFAULT_BACKUPS,
            verify_on_save: true,
            dirty: false,
            on_disk: Some(stamp(&bytes)),
        })
    }

    /// Path of the vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True if there are changes not yet saved.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Number of rotating backups kept on save (0 disables backups). Default 3.
    pub fn set_backup_count(&mut self, n: usize) {
        self.backups = n;
    }

    /// Re-decrypt each save in memory before writing it. Default on.
    /// Doubles save time (one extra key derivation) in exchange for never
    /// replacing a good file with one that cannot be opened.
    pub fn set_verify_on_save(&mut self, on: bool) {
        self.verify_on_save = on;
    }

    /// Argon2id settings of this vault, or `None` if it uses another KDF
    /// (older KeePass vaults may use AES-KDF or Argon2d).
    pub fn kdf_params(&self) -> Option<KdfParams> {
        KdfParams::from_kdbx(&self.db.config.kdf_config)
    }

    // ---------------------------------------------------------------- reading

    /// All entries, sorted by title. Entries in the recycle bin are left out.
    pub fn entries(&self) -> Vec<EntrySummary> {
        let mut out: Vec<EntrySummary> = self
            .db
            .iter_all_entries()
            .filter(|e| !self.in_recycle_bin(e.parent().id()))
            .map(|e| summarize(&e))
            .collect();
        out.sort_by_key(|s| s.title.to_lowercase());
        out
    }

    /// Entries in the recycle bin, most recently deleted first.
    pub fn trash(&self) -> Vec<TrashedEntry> {
        let mut out: Vec<TrashedEntry> = self
            .db
            .iter_all_entries()
            .filter(|e| self.in_recycle_bin(e.parent().id()))
            .map(|e| TrashedEntry {
                deleted: e.times.location_changed.map(|t| t.and_utc().timestamp()),
                from_group: e
                    .previous_parent()
                    .map(|g| g.name.clone())
                    .unwrap_or_else(|| self.db.root().name.clone()),
                summary: summarize(&e),
            })
            .collect();
        out.sort_by_key(|t| std::cmp::Reverse(t.deleted));
        out
    }

    /// Raw database access for sibling modules; marks the vault as changed.
    pub(crate) fn db_mut(&mut self) -> &mut Database {
        self.dirty = true;
        &mut self.db
    }

    /// Call `f` for each entry outside the recycle bin, in [`Vault::entries`] order.
    pub(crate) fn for_each_entry(&self, mut f: impl FnMut(&Entry)) {
        for s in self.entries() {
            if let Some(e) = self.db.entry(EntryId::from_uuid(s.id)) {
                f(&e);
            }
        }
    }

    /// The recycle bin group, if the vault has a usable one. A bin id that
    /// points at the top-level group (damaged or crafted file) is ignored, or
    /// every entry would count as deleted and "Empty" would wipe the vault.
    fn recycle_bin_id(&self) -> Option<GroupId> {
        let bin = self.db.recycle_bin()?;
        if bin.id() == self.db.root().id() || bin.parent().is_none() {
            return None;
        }
        Some(bin.id())
    }

    /// Whether `group` is the recycle bin or inside it.
    fn in_recycle_bin(&self, group: GroupId) -> bool {
        let Some(bin) = self.recycle_bin_id() else { return false };
        let mut gid = group;
        loop {
            if gid == bin {
                return true;
            }
            match self.db.group(gid).and_then(|g| g.parent().map(|p| p.id())) {
                Some(parent) => gid = parent,
                None => return false,
            }
        }
    }

    /// Whether the entry is in the recycle bin.
    pub fn is_trashed(&self, id: Uuid) -> Result<bool> {
        let entry = self.db.entry(EntryId::from_uuid(id)).ok_or(VaultError::EntryNotFound(id))?;
        Ok(self.in_recycle_bin(entry.parent().id()))
    }

    /// Case-insensitive search over title, user name, URL and tags.
    pub fn search(&self, query: &str) -> Vec<EntrySummary> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return self.entries();
        }
        self.entries()
            .into_iter()
            .filter(|s| {
                s.title.to_lowercase().contains(&q)
                    || s.username.to_lowercase().contains(&q)
                    || s.url.to_lowercase().contains(&q)
                    || s.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .collect()
    }

    /// The entry's password.
    pub fn password(&self, id: Uuid) -> Result<SecretString> {
        self.secret_field(id, fields::PASSWORD)
    }

    /// The entry's notes.
    pub fn notes(&self, id: Uuid) -> Result<SecretString> {
        self.secret_field(id, fields::NOTES)
    }

    fn secret_field(&self, id: Uuid, name: &str) -> Result<SecretString> {
        let entry = self
            .db
            .entry(EntryId::from_uuid(id))
            .ok_or(VaultError::EntryNotFound(id))?;
        Ok(SecretString::from(entry.get(name).unwrap_or_default().to_owned()))
    }

    /// When the entry was created and last changed, as Unix seconds (UTC).
    /// `None` if the file doesn't record it.
    pub fn entry_times(&self, id: Uuid) -> Result<(Option<i64>, Option<i64>)> {
        let entry = self
            .db
            .entry(EntryId::from_uuid(id))
            .ok_or(VaultError::EntryNotFound(id))?;
        // KDBX stores times as UTC without a zone; convert to Unix seconds.
        let created = entry.times.creation.map(|t| t.and_utc().timestamp());
        let modified = entry.times.last_modification.map(|t| t.and_utc().timestamp());
        Ok((created, modified))
    }

    /// Number of previous versions stored for an entry.
    pub fn history_len(&self, id: Uuid) -> Result<usize> {
        let entry = self
            .db
            .entry(EntryId::from_uuid(id))
            .ok_or(VaultError::EntryNotFound(id))?;
        Ok(entry.history.as_ref().map_or(0, |h| h.get_entries().len()))
    }

    /// Previous versions of an entry, newest first. Each lists what changed in
    /// the version that came after it (the next newer one, or the current entry).
    pub fn history(&self, id: Uuid) -> Result<Vec<EntryVersion>> {
        let entry = self.db.entry(EntryId::from_uuid(id)).ok_or(VaultError::EntryNotFound(id))?;
        let Some(history) = entry.history.as_ref() else { return Ok(Vec::new()) };
        let mut order: Vec<(usize, &Entry)> = history.get_entries().iter().enumerate().collect();
        // Newest first, whatever order the file stored them in.
        order.sort_by_key(|(_, e)| std::cmp::Reverse(e.times.last_modification));

        let current: &Entry = &entry;
        let mut newer = current;
        let mut out = Vec::with_capacity(order.len());
        for (index, version) in order {
            out.push(EntryVersion {
                index,
                modified: version.times.last_modification.map(|t| t.and_utc().timestamp()),
                title: field(version, fields::TITLE),
                username: field(version, fields::USERNAME),
                url: field(version, fields::URL),
                tags: version.tags.clone(),
                notes: SecretString::from(field(version, fields::NOTES)),
                has_password: version.get(fields::PASSWORD).is_some_and(|p| !p.is_empty()),
                changed: diff(version, newer),
            });
            newer = version;
        }
        Ok(out)
    }

    /// The password stored in one previous version (explicit user action only).
    pub fn history_password(&self, id: Uuid, index: usize) -> Result<SecretString> {
        let entry = self.db.entry(EntryId::from_uuid(id)).ok_or(VaultError::EntryNotFound(id))?;
        let version = entry
            .history
            .as_ref()
            .and_then(|h| h.get_entries().get(index))
            .ok_or(VaultError::EntryNotFound(id))?;
        Ok(SecretString::from(field(version, fields::PASSWORD)))
    }

    // ---------------------------------------------------------------- writing
    // Changes stay in memory until `save()`.

    /// Add an entry to the root group. Returns its id.
    pub fn add_entry(&mut self, new: NewEntry) -> Uuid {
        let id = self
            .db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected(fields::TITLE, new.title.as_str());
                e.set_unprotected(fields::USERNAME, new.username.as_str());
                e.set_protected(fields::PASSWORD, new.password.expose_secret());
                e.set_unprotected(fields::URL, new.url.as_str());
                e.set_protected(fields::NOTES, new.notes.expose_secret());
                e.tags = new.tags.clone();
            })
            .id();
        self.dirty = true;
        id.uuid()
    }

    /// Change an entry. The previous version is kept in the entry's history
    /// (up to the vault's history limit, 10 by default).
    pub fn update_entry(&mut self, id: Uuid, update: EntryUpdate) -> Result<()> {
        let max_history = self.history_max();
        let mut entry = self
            .db
            .entry_mut(EntryId::from_uuid(id))
            .ok_or(VaultError::EntryNotFound(id))?;

        // Saving without changes must not push a real version out of history.
        let differs = |name: &str, v: &str| entry.get(name).unwrap_or_default() != v;
        let changed = update.title.as_ref().is_some_and(|v| differs(fields::TITLE, v))
            || update.username.as_ref().is_some_and(|v| differs(fields::USERNAME, v))
            || update.password.as_ref().is_some_and(|v| differs(fields::PASSWORD, v.expose_secret()))
            || update.url.as_ref().is_some_and(|v| differs(fields::URL, v))
            || update.notes.as_ref().is_some_and(|v| differs(fields::NOTES, v.expose_secret()))
            || update.tags.as_ref().is_some_and(|v| *v != entry.tags);
        if !changed {
            return Ok(());
        }

        entry.edit_tracking(|t| {
            if let Some(v) = &update.title {
                t.set_unprotected(fields::TITLE, v.as_str());
            }
            if let Some(v) = &update.username {
                t.set_unprotected(fields::USERNAME, v.as_str());
            }
            if let Some(v) = &update.password {
                t.set_protected(fields::PASSWORD, v.expose_secret());
            }
            if let Some(v) = &update.url {
                t.set_unprotected(fields::URL, v.as_str());
            }
            if let Some(v) = &update.notes {
                t.set_protected(fields::NOTES, v.expose_secret());
            }
            if let Some(v) = &update.tags {
                t.tags = v.clone();
            }
        });
        trim_history(&mut entry, max_history);
        self.db.remove_unused_attachments();
        self.dirty = true;
        Ok(())
    }

    /// Permanently delete an entry (recorded as deleted, so KeePass-style
    /// merges do not bring it back).
    pub fn delete_entry(&mut self, id: Uuid) -> Result<()> {
        let mut entry = self
            .db
            .entry_mut(EntryId::from_uuid(id))
            .ok_or(VaultError::EntryNotFound(id))?;
        entry.track_changes().remove();
        self.dirty = true;
        Ok(())
    }

    /// Move an entry to the recycle bin (created on first use, KeePass-style).
    /// Returns `false` if it was deleted permanently instead: when it was already
    /// in the bin, or the vault has the recycle bin turned off (a KeePassXC setting).
    pub fn recycle_entry(&mut self, id: Uuid) -> Result<bool> {
        if self.db.meta.recyclebin_enabled == Some(false) || self.is_trashed(id)? {
            self.delete_entry(id)?;
            return Ok(false);
        }
        let bin = self.ensure_recycle_bin();
        self.move_entry(id, bin)?;
        Ok(true)
    }

    /// Put an entry from the recycle bin back where it came from (or in the
    /// top-level group if that group no longer exists).
    pub fn restore_entry(&mut self, id: Uuid) -> Result<()> {
        let entry = self.db.entry(EntryId::from_uuid(id)).ok_or(VaultError::EntryNotFound(id))?;
        if !self.in_recycle_bin(entry.parent().id()) {
            return Ok(());
        }
        let target = entry
            .previous_parent()
            .map(|g| g.id())
            .filter(|g| !self.in_recycle_bin(*g))
            .unwrap_or_else(|| self.db.root().id());
        self.move_entry(id, target)
    }

    /// Permanently delete everything in the recycle bin. Returns how many entries were removed.
    pub fn empty_recycle_bin(&mut self) -> Result<usize> {
        let Some(bin) = self.recycle_bin_id() else { return Ok(0) };
        let ids: Vec<Uuid> = self.trash().into_iter().map(|t| t.summary.id).collect();
        for id in &ids {
            self.delete_entry(*id)?;
        }
        let subgroups: Vec<GroupId> = self
            .db
            .group(bin)
            .map(|g| g.groups().map(|s| s.id()).collect())
            .unwrap_or_default();
        for g in subgroups {
            if let Some(mut group) = self.db.group_mut(g) {
                let _ = group.track_changes().remove();
            }
        }
        self.dirty = true;
        Ok(ids.len())
    }

    fn ensure_recycle_bin(&mut self) -> GroupId {
        if let Some(bin) = self.recycle_bin_id() {
            return bin;
        }
        let id = {
            let mut root = self.db.root_mut();
            let mut g = root.add_group();
            g.name = "Recycle Bin".into();
            g.set_icon_builtin(RECYCLE_BIN_ICON);
            g.enable_autotype = Some(false);
            g.enable_searching = Some(false);
            g.id()
        };
        self.db.meta.recyclebin_enabled = Some(true);
        self.db.meta.recyclebin_uuid = Some(id.uuid());
        self.db.meta.recyclebin_changed = Some(Times::now());
        id
    }

    fn move_entry(&mut self, id: Uuid, to: GroupId) -> Result<()> {
        let mut entry = self.db.entry_mut(EntryId::from_uuid(id)).ok_or(VaultError::EntryNotFound(id))?;
        entry.move_to(to).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        entry.times.location_changed = Some(Times::now());
        self.dirty = true;
        Ok(())
    }

    /// Change the master password and save immediately. On failure the old
    /// password stays in effect and the file is unchanged.
    pub fn change_master_password(&mut self, new_password: &SecretString) -> Result<()> {
        let new_key = make_key(new_password)?;
        let old_key = std::mem::replace(&mut self.key, new_key);
        if let Err(e) = self.save() {
            self.key = old_key;
            return Err(e);
        }
        Ok(())
    }

    /// Change the key-derivation settings and save immediately.
    pub fn set_kdf_params(&mut self, kdf: KdfParams) -> Result<()> {
        kdf.validate()?;
        let old = std::mem::replace(&mut self.db.config.kdf_config, kdf.to_kdbx());
        if let Err(e) = self.save() {
            self.db.config.kdf_config = old;
            return Err(e);
        }
        Ok(())
    }

    /// Apply a change and save it as one step. If the change or the save fails,
    /// the vault in memory is restored to exactly how it was, so the UI never
    /// shows data that is not on disk.
    pub fn commit<T>(&mut self, change: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        let snapshot = self.db.clone();
        let was_dirty = self.dirty;
        let result = change(self).and_then(|value| self.save().map(|()| value));
        if result.is_err() {
            self.db = snapshot;
            self.dirty = was_dirty;
        }
        result
    }

    /// True if the vault is in an older KeePass format (KDBX 3.x) and must be
    /// upgraded with [`Vault::upgrade_format`] before changes can be saved.
    pub fn needs_format_upgrade(&self) -> bool {
        matches!(self.db.config.version, DatabaseVersion::KDB3(_))
    }

    /// Convert a KDBX 3.x vault to KDBX 4 and save it. The key derivation is
    /// replaced with Argon2id (`kdf`); the outer cipher is kept. The previous
    /// file is kept as `<file>.bak1`. Afterwards the vault needs a KDBX 4 capable
    /// app (KeePass 2.35+, KeePassXC 2.3+, current KeePassDX/Strongbox).
    /// On failure nothing changes, in memory or on disk.
    pub fn upgrade_format(&mut self, kdf: KdfParams) -> Result<()> {
        kdf.validate()?;
        match self.db.config.version {
            DatabaseVersion::KDB4(_) => return Ok(()),
            DatabaseVersion::KDB3(_) => {}
            _ => return Err(VaultError::Unsupported("KeePass 1.x (.kdb) vaults cannot be upgraded".into())),
        }
        let old = self.db.config.clone();
        self.db.config.version = keepass::CURRENT_TARGET_DATABASE_VERSION;
        self.db.config.kdf_config = kdf.to_kdbx();
        if let Err(e) = self.save() {
            self.db.config = old;
            return Err(e);
        }
        Ok(())
    }

    /// Encrypt and write the vault: verify in memory, check that no other
    /// program changed the file, then replace it atomically (rotating backups).
    pub fn save(&mut self) -> Result<()> {
        let buf = self.encrypt()?;
        self.check_unchanged_on_disk()?;
        storage::write_atomic(&self.path, &buf, self.backups)?;
        self.on_disk = Some(stamp(&buf));
        self.dirty = false;
        Ok(())
    }

    /// Whether the file on disk was changed by another program since this
    /// vault last read or wrote it (always `false` if the file is gone).
    pub fn changed_on_disk(&self) -> Result<bool> {
        let Some(expected) = &self.on_disk else { return Ok(false) };
        match read_capped(&self.path, MAX_VAULT_BYTES) {
            Ok(current) => Ok(stamp(&current) != *expected),
            Err(VaultError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn check_unchanged_on_disk(&self) -> Result<()> {
        if self.changed_on_disk()? {
            return Err(VaultError::ChangedOnDisk);
        }
        Ok(())
    }

    /// Encrypt the vault and (if enabled) prove the result decrypts back to the same data.
    fn encrypt(&mut self) -> Result<Vec<u8>> {
        match self.db.config.version {
            DatabaseVersion::KDB4(_) => {}
            DatabaseVersion::KDB3(_) => return Err(VaultError::NeedsFormatUpgrade),
            _ => return Err(VaultError::Unsupported("KeePass 1.x (.kdb) vaults are read-only".into())),
        }
        self.db
            .upgrade()
            .map_err(|e| VaultError::Unsupported(e.to_string()))?;

        let mut buf = Vec::new();
        self.db
            .save(&mut buf, self.key.clone())
            .map_err(|e| VaultError::Save(e.to_string()))?;

        if self.verify_on_save {
            let check = Database::parse(&buf, self.key.clone()).map_err(|_| VaultError::VerifyFailed)?;
            if !same_contents(&check, &self.db) {
                return Err(VaultError::VerifyFailed);
            }
        }
        Ok(buf)
    }

    fn history_max(&self) -> usize {
        match self.db.meta.history_max_items {
            Some(n) if n >= 0 => n as usize,
            Some(_) => usize::MAX, // KeePass: -1 means unlimited
            None => DEFAULT_HISTORY_MAX,
        }
    }
}

/// Read a whole regular file, refusing anything larger than `max` bytes
/// (and devices, pipes or folders), so a bad path cannot exhaust memory.
pub fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let too_large = || VaultError::TooLarge(max / (1024 * 1024));
    if meta.len() > max {
        return Err(too_large());
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(too_large());
    }
    Ok(buf)
}

/// Whether a freshly re-parsed save holds the same entries as the live vault:
/// same ids, places, fields, tags and history depth.
fn same_contents(saved: &Database, live: &Database) -> bool {
    if saved.num_entries() != live.num_entries() || saved.num_groups() != live.num_groups() {
        return false;
    }
    let depth = |e: &Entry| e.history.as_ref().map_or(0, |h| h.get_entries().len());
    live.iter_all_entries().all(|e| {
        saved.entry(e.id()).is_some_and(|s| {
            s.parent().id() == e.parent().id()
                && s.tags == e.tags
                && s.fields.len() == e.fields.len()
                && e.fields.keys().all(|k| s.get(k) == e.get(k))
                && depth(&s) == depth(&e)
        })
    })
}

fn make_key(password: &SecretString) -> Result<DatabaseKey> {
    let p = password.expose_secret();
    if p.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    Ok(DatabaseKey::new().with_password(p))
}

/// Keep only the newest `max` history versions.
fn trim_history(entry: &mut Entry, max: usize) {
    let Some(history) = &entry.history else { return };
    let versions = history.get_entries();
    if versions.len() <= max {
        return;
    }
    // History is newest-first and `add_entry` inserts at the front,
    // so rebuild from oldest kept to newest.
    let keep: Vec<Entry> = versions[..max].to_vec();
    let mut trimmed = History::default();
    for version in keep.into_iter().rev() {
        trimmed.add_entry(version);
    }
    entry.history = Some(trimmed);
}

fn field(e: &Entry, name: &str) -> String {
    e.get(name).unwrap_or_default().to_owned()
}

/// Which fields differ between an older version and the one that replaced it.
fn diff(older: &Entry, newer: &Entry) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (key, name) in [
        (fields::TITLE, "title"),
        (fields::USERNAME, "username"),
        (fields::PASSWORD, "password"),
        (fields::URL, "url"),
        (fields::NOTES, "notes"),
    ] {
        if older.get(key) != newer.get(key) {
            out.push(name);
        }
    }
    if older.tags != newer.tags {
        out.push("tags");
    }
    out
}

fn summarize(e: &EntryRef<'_>) -> EntrySummary {
    EntrySummary {
        id: e.id().uuid(),
        title: e.get_title().unwrap_or_default().to_owned(),
        username: e.get_username().unwrap_or_default().to_owned(),
        url: e.get_url().unwrap_or_default().to_owned(),
        tags: e.tags.clone(),
        group: e.parent().name.clone(),
        has_password: !e.get(fields::PASSWORD).unwrap_or_default().is_empty(),
        created: e.times.creation.map(|t| t.and_utc().timestamp()),
        modified: e.times.last_modification.map(|t| t.and_utc().timestamp()),
    }
}
