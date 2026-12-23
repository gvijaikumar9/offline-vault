//! Crash-safe file writes.

use std::{
    ffi::OsString,
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

/// Write `data` to `path` so that a crash or power cut leaves either the old
/// file or the new file, never a half-written one.
///
/// 1. Write to a temp file in the same directory and flush it to disk.
/// 2. Copy the current file to a staging backup (the live file is untouched).
/// 3. Rename the temp file over `path` (atomic replace on Windows, macOS, Linux).
/// 4. Only then rotate backups: staging -> `<file>.bak1` (newest) ... `.bak<keep>` (oldest).
///
/// An `Err` always means `path` still holds the old contents, so callers can
/// safely roll back their in-memory state. Problems after the replace (backup
/// rotation, directory sync) are not reported as errors: the new data is in place.
pub(crate) fn write_atomic(path: &Path, data: &[u8], keep_backups: usize) -> io::Result<()> {
    replace(path, data, keep_backups, false)
}

/// Like [`write_atomic`] but fails with `AlreadyExists` instead of replacing a file.
pub(crate) fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    replace(path, data, 0, true)
}

fn replace(path: &Path, data: &[u8], keep_backups: usize, must_be_new: bool) -> io::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let mut tmp = tempfile::Builder::new()
        .prefix(".vault-")
        .suffix(".tmp")
        .tempfile_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;

    if must_be_new {
        tmp.persist_noclobber(path).map_err(|e| e.error)?;
        let _ = sync_dir(dir);
        return Ok(());
    }

    let staging = staging_path(path);
    let staged = keep_backups > 0 && path.exists() && fs::copy(path, &staging).is_ok();

    if let Err(e) = persist_with_retry(tmp, path) {
        if staged {
            let _ = fs::remove_file(&staging);
        }
        return Err(e);
    }
    let _ = sync_dir(dir);

    if staged {
        // Best effort: the new vault is already safely in place.
        let _ = rotate_backups(path, &staging, keep_backups);
    }
    Ok(())
}

/// Antivirus scanners, the search indexer and sync clients (OneDrive, Dropbox)
/// briefly open files on Windows, making a rename fail with a sharing
/// violation. Retry a few times before giving up.
fn persist_with_retry(mut tmp: tempfile::NamedTempFile, path: &Path) -> io::Result<()> {
    const ATTEMPTS: u32 = 5;
    for attempt in 1..=ATTEMPTS {
        match tmp.persist(path) {
            Ok(_) => return Ok(()),
            Err(e) if attempt < ATTEMPTS && is_transient(&e.error) => {
                tmp = e.file;
                std::thread::sleep(Duration::from_millis(50 * u64::from(attempt)));
            }
            Err(e) => return Err(e.error),
        }
    }
    unreachable!("the last attempt always returns")
}

fn is_transient(e: &io::Error) -> bool {
    // Windows: ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33).
    cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33))
}

/// `vault.kdbx` -> `vault.kdbx.bak<n>`.
pub(crate) fn backup_path(path: &Path, n: usize) -> PathBuf {
    let mut name: OsString = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".bak{n}"));
    path.with_file_name(name)
}

fn staging_path(path: &Path) -> PathBuf {
    let mut name: OsString = path.file_name().unwrap_or_default().to_owned();
    name.push(".bak-new");
    path.with_file_name(name)
}

fn rotate_backups(path: &Path, staging: &Path, keep: usize) -> io::Result<()> {
    let oldest = backup_path(path, keep);
    if oldest.exists() {
        fs::remove_file(&oldest)?;
    }
    for n in (1..keep).rev() {
        let from = backup_path(path, n);
        if from.exists() {
            fs::rename(&from, backup_path(path, n + 1))?;
        }
    }
    fs::rename(staging, backup_path(path, 1))
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    // Make the rename itself durable.
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    // NTFS journals the rename's metadata; there is no directory handle to flush.
    Ok(())
}
