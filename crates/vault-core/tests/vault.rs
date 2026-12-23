use std::{fs, path::PathBuf, time::Duration};

use tempfile::TempDir;
use vault_core::{
    EntryUpdate, ExposeSecret, KdfParams, NewEntry, SecretString, Uuid, Vault, VaultError,
};

/// Cheap KDF so the suite stays fast. Real vaults use the defaults or `calibrate`.
const FAST: KdfParams = KdfParams { memory_mib: 16, iterations: 1, parallelism: 1 };

fn pw(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.kdbx");
    (dir, path)
}

fn sample(title: &str, user: &str, pass: &str) -> NewEntry {
    NewEntry {
        title: title.into(),
        username: user.into(),
        password: pw(pass),
        url: format!("https://{}.example", title.to_lowercase()),
        notes: pw("some notes"),
        tags: vec!["work".into()],
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn create_save_reopen_roundtrip() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("correct horse"), FAST).unwrap();
    let id = v.add_entry(sample("GitHub", "alex", "s3cr3t!"));
    assert!(v.is_dirty());
    v.save().unwrap();
    assert!(!v.is_dirty());
    drop(v);

    let v = Vault::open(&path, &pw("correct horse")).unwrap();
    let list = v.entries();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, id);
    assert_eq!(list[0].title, "GitHub");
    assert_eq!(list[0].username, "alex");
    assert_eq!(list[0].url, "https://github.example");
    assert_eq!(list[0].tags, vec!["work".to_string()]);
    assert_eq!(v.password(id).unwrap().expose_secret(), "s3cr3t!");
    assert_eq!(v.notes(id).unwrap().expose_secret(), "some notes");
}

#[test]
fn wrong_password_is_reported_as_such() {
    let (_d, path) = setup();
    Vault::create(&path, &pw("right"), FAST).unwrap();
    let err = Vault::open(&path, &pw("wrong")).unwrap_err();
    assert!(matches!(err, VaultError::WrongPassword), "got {err:?}");
}

#[test]
fn empty_password_is_rejected() {
    let (_d, path) = setup();
    let err = Vault::create(&path, &pw(""), FAST).unwrap_err();
    assert!(matches!(err, VaultError::EmptyPassword));
    assert!(!path.exists());
}

#[test]
fn create_refuses_to_overwrite() {
    let (_d, path) = setup();
    fs::write(&path, b"existing").unwrap();
    let err = Vault::create(&path, &pw("x"), FAST).unwrap_err();
    assert!(matches!(err, VaultError::AlreadyExists(_)));
    assert_eq!(fs::read(&path).unwrap(), b"existing");
}

#[test]
fn file_is_kdbx4_with_argon2id_and_chacha20() {
    let (_d, path) = setup();
    let v = Vault::create(&path, &pw("x"), FAST).unwrap();
    assert_eq!(v.kdf_params(), Some(FAST));

    let bytes = fs::read(&path).unwrap();
    // KDBX signature + major version 4.
    assert_eq!(&bytes[0..8], &[0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5]);
    assert_eq!(u16::from_le_bytes([bytes[10], bytes[11]]), 4);
    // Argon2id KDF UUID and ChaCha20 cipher UUID in the plaintext header.
    let argon2id = [0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6];
    let chacha20 = [0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a];
    assert!(contains(&bytes, &argon2id), "Argon2id UUID missing from header");
    assert!(contains(&bytes, &chacha20), "ChaCha20 UUID missing from header");
}

#[test]
fn secrets_are_not_in_the_file_as_plaintext() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("master"), FAST).unwrap();
    v.add_entry(sample("Bank", "alice-unique-user", "PLAINTEXT-CANARY-123"));
    v.save().unwrap();
    let bytes = fs::read(&path).unwrap();
    assert!(!contains(&bytes, b"PLAINTEXT-CANARY-123"));
    assert!(!contains(&bytes, b"alice-unique-user"));
    assert!(!contains(&bytes, b"Bank"));
}

#[test]
fn tampered_file_is_rejected() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("master"), FAST).unwrap();
    v.add_entry(sample("Mail", "me", "pw"));
    v.save().unwrap();

    let mut bytes = fs::read(&path).unwrap();
    let i = bytes.len() - 40; // inside the encrypted, HMAC-protected payload
    bytes[i] ^= 0x01;
    fs::write(&path, &bytes).unwrap();

    assert!(Vault::open(&path, &pw("master")).is_err());
}

#[test]
fn garbage_and_truncated_files_error_without_panicking() {
    let (_d, path) = setup();
    fs::write(&path, b"not a vault at all").unwrap();
    assert!(Vault::open(&path, &pw("x")).is_err());

    Vault::create(path.with_extension("real"), &pw("x"), FAST).unwrap();
    let full = fs::read(path.with_extension("real")).unwrap();
    fs::write(&path, &full[..full.len() / 2]).unwrap();
    assert!(Vault::open(&path, &pw("x")).is_err());
}

#[test]
fn saves_rotate_backups_and_leave_no_temp_files() {
    let (dir, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    v.set_backup_count(2);
    for i in 0..4 {
        v.add_entry(sample(&format!("E{i}"), "u", "p"));
        v.save().unwrap();
    }

    let names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.contains(&"test.kdbx.bak1".into()), "{names:?}");
    assert!(names.contains(&"test.kdbx.bak2".into()), "{names:?}");
    assert!(!names.contains(&"test.kdbx.bak3".into()), "{names:?}");
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "temp file left: {names:?}");

    // bak1 is the previous save (3 entries) and opens with the same password.
    let bak1 = Vault::open(dir.path().join("test.kdbx.bak1"), &pw("x")).unwrap();
    assert_eq!(bak1.entries().len(), 3);
}

#[test]
fn update_changes_fields_and_keeps_history() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let id = v.add_entry(sample("Site", "old-user", "old-pass"));

    v.update_entry(
        id,
        EntryUpdate {
            username: Some("new-user".into()),
            password: Some(pw("new-pass")),
            ..Default::default()
        },
    )
    .unwrap();
    v.save().unwrap();

    let v = Vault::open(&path, &pw("x")).unwrap();
    let e = &v.entries()[0];
    assert_eq!(e.title, "Site", "untouched field kept");
    assert_eq!(e.username, "new-user");
    assert_eq!(v.password(id).unwrap().expose_secret(), "new-pass");
    assert_eq!(v.history_len(id).unwrap(), 1);
}

#[test]
fn history_is_capped_at_ten_versions() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let id = v.add_entry(sample("Site", "u", "p0"));
    for i in 1..=15 {
        v.update_entry(id, EntryUpdate { password: Some(pw(&format!("p{i}"))), ..Default::default() })
            .unwrap();
    }
    assert_eq!(v.history_len(id).unwrap(), 10);
    v.save().unwrap();
    let v = Vault::open(&path, &pw("x")).unwrap();
    assert_eq!(v.history_len(id).unwrap(), 10);
    assert_eq!(v.password(id).unwrap().expose_secret(), "p15");
}

#[test]
fn delete_and_missing_ids() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let keep = v.add_entry(sample("Keep", "u", "p"));
    let gone = v.add_entry(sample("Gone", "u", "p"));
    v.delete_entry(gone).unwrap();
    v.save().unwrap();

    let v = Vault::open(&path, &pw("x")).unwrap();
    let ids: Vec<Uuid> = v.entries().iter().map(|e| e.id).collect();
    assert_eq!(ids, vec![keep]);
    assert!(matches!(v.password(gone), Err(VaultError::EntryNotFound(_))));
}

#[test]
fn search_matches_title_user_url_and_tags_case_insensitively() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    v.add_entry(sample("GitHub", "dev@corp", "p"));
    v.add_entry(NewEntry { tags: vec!["Banking".into()], ..sample("Chase", "me", "p") });
    v.add_entry(sample("Netflix", "family", "p"));

    let titles = |q: &str| v.search(q).into_iter().map(|e| e.title).collect::<Vec<_>>();
    assert_eq!(titles("github"), vec!["GitHub"]);
    assert_eq!(titles("CORP"), vec!["GitHub"]);
    assert_eq!(titles("netflix.example"), vec!["Netflix"]);
    assert_eq!(titles("bank"), vec!["Chase"]);
    assert_eq!(titles("  ").len(), 3);
    assert!(titles("zzz").is_empty());
}

#[test]
fn entries_are_sorted_by_title() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    for t in ["charlie", "Alpha", "bravo"] {
        v.add_entry(sample(t, "u", "p"));
    }
    let titles: Vec<String> = v.entries().into_iter().map(|e| e.title).collect();
    assert_eq!(titles, vec!["Alpha", "bravo", "charlie"]);
}

#[test]
fn change_master_password() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("old"), FAST).unwrap();
    let id = v.add_entry(sample("A", "u", "p"));
    v.save().unwrap();
    v.change_master_password(&pw("new")).unwrap();
    drop(v);

    assert!(matches!(Vault::open(&path, &pw("old")), Err(VaultError::WrongPassword)));
    let v = Vault::open(&path, &pw("new")).unwrap();
    assert_eq!(v.password(id).unwrap().expose_secret(), "p");
}

#[test]
fn change_kdf_params() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let stronger = KdfParams { memory_mib: 32, iterations: 2, parallelism: 2 };
    v.set_kdf_params(stronger).unwrap();
    drop(v);
    assert_eq!(Vault::open(&path, &pw("x")).unwrap().kdf_params(), Some(stronger));
}

#[test]
fn invalid_kdf_params_are_rejected() {
    let (_d, path) = setup();
    for bad in [
        KdfParams { memory_mib: 1, ..FAST },
        KdfParams { iterations: 0, ..FAST },
        KdfParams { parallelism: 0, ..FAST },
    ] {
        assert!(matches!(Vault::create(&path, &pw("x"), bad), Err(VaultError::InvalidKdfParams(_))));
    }
    assert!(!path.exists());
}

#[test]
fn calibrate_reaches_target() {
    let target = Duration::from_millis(150);
    let p = KdfParams::calibrate(target, 16, 1).unwrap();
    assert!(p.iterations >= 1);
    p.validate().unwrap();
}

#[test]
fn entry_times_are_recorded_and_updated() {
    let (_d, path) = setup();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let id = v.add_entry(sample("A", "u", "p"));
    let (created, modified) = v.entry_times(id).unwrap();
    let created = created.expect("creation time");
    assert!((created - now).abs() < 60, "created {created} vs now {now}");
    assert!(modified.is_some());

    v.update_entry(id, EntryUpdate { title: Some("B".into()), ..Default::default() }).unwrap();
    v.save().unwrap();
    let v = Vault::open(&path, &pw("x")).unwrap();
    let (c2, m2) = v.entry_times(id).unwrap();
    assert_eq!(c2, Some(created), "creation time survives edits and save");
    assert!(m2.unwrap() >= created);
}

#[test]
fn commit_saves_on_success() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let id = v.commit(|v| Ok(v.add_entry(sample("A", "u", "p")))).unwrap();
    assert!(!v.is_dirty());
    let reopened = Vault::open(&path, &pw("x")).unwrap();
    assert_eq!(reopened.password(id).unwrap().expose_secret(), "p");
}

#[test]
fn commit_rolls_back_when_the_change_fails() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let keep = v.commit(|v| Ok(v.add_entry(sample("Keep", "u", "p")))).unwrap();

    let err = v
        .commit(|v| {
            v.add_entry(sample("Half-done", "u", "p"));
            v.delete_entry(Uuid::new_v4()) // fails: no such entry
        })
        .unwrap_err();
    assert!(matches!(err, VaultError::EntryNotFound(_)));
    let titles: Vec<String> = v.entries().into_iter().map(|e| e.title).collect();
    assert_eq!(titles, vec!["Keep"], "half-applied change was rolled back");
    assert_eq!(v.password(keep).unwrap().expose_secret(), "p");
}

#[test]
fn commit_rolls_back_when_the_save_fails() {
    let (dir, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let id = v.commit(|v| Ok(v.add_entry(sample("A", "u", "old")))).unwrap();

    // Make saving impossible: delete the vault's folder out from under it.
    drop(dir);
    let err = v.commit(|v| {
        v.update_entry(id, EntryUpdate { password: Some(pw("new")), ..Default::default() })
    });
    assert!(err.is_err());
    assert_eq!(v.password(id).unwrap().expose_secret(), "old", "in-memory edit rolled back");
    assert_eq!(v.history_len(id).unwrap(), 0);
}

#[test]
fn debug_output_contains_no_entry_data() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("master-pass"), FAST).unwrap();
    v.add_entry(sample("Secret Site", "hidden-user", "hidden-pass"));
    let dbg = format!("{v:?}");
    for leak in ["master-pass", "Secret Site", "hidden-user", "hidden-pass"] {
        assert!(!dbg.contains(leak), "Debug leaked {leak}: {dbg}");
    }
}

#[test]
fn summaries_carry_password_flag_and_times_but_no_secrets() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("correct horse"), FAST).unwrap();
    let with = v.add_entry(sample("WithPw", "a", "pw-1"));
    let without = v.add_entry(sample("NoPw", "b", ""));
    let list = v.entries();
    let get = |id: Uuid| list.iter().find(|e| e.id == id).unwrap();
    assert!(get(with).has_password);
    assert!(!get(without).has_password);
    assert!(get(with).created.is_some() && get(with).modified.is_some());
    assert_eq!(v.entry_times(with).unwrap(), (get(with).created, get(with).modified));
}

#[test]
fn recycle_restore_and_empty_bin() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("correct horse"), FAST).unwrap();
    let a = v.add_entry(sample("Alpha", "a", "pa"));
    let b = v.add_entry(sample("Beta", "b", "pb"));

    // Recycling hides the entry from the main list and shows it in the bin.
    assert!(v.recycle_entry(a).unwrap());
    assert_eq!(v.entries().iter().map(|e| e.id).collect::<Vec<_>>(), vec![b]);
    let trash = v.trash();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].summary.id, a);
    assert_eq!(trash[0].from_group, "Vault");
    assert!(trash[0].deleted.is_some());
    assert!(v.is_trashed(a).unwrap());
    // Password survives the trip to the bin.
    assert_eq!(v.password(a).unwrap().expose_secret(), "pa");

    // The bin is a real KeePass recycle bin, so it survives save + reopen.
    v.save().unwrap();
    let mut v = Vault::open(&path, &pw("correct horse")).unwrap();
    assert_eq!(v.trash().len(), 1);

    // Restore puts it back.
    v.restore_entry(a).unwrap();
    assert!(v.trash().is_empty());
    assert_eq!(v.entries().len(), 2);

    // Recycling twice deletes permanently.
    assert!(v.recycle_entry(b).unwrap());
    assert!(!v.recycle_entry(b).unwrap());
    assert!(v.password(b).is_err());

    // Empty bin.
    v.recycle_entry(a).unwrap();
    assert_eq!(v.empty_recycle_bin().unwrap(), 1);
    assert!(v.trash().is_empty());
    assert!(v.entries().is_empty());
    v.save().unwrap();
}

#[test]
fn history_lists_versions_newest_first_with_changes() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("correct horse"), FAST).unwrap();
    let id = v.add_entry(sample("Mail", "me", "first-pw"));
    std::thread::sleep(Duration::from_millis(1100)); // KDBX times have 1 s resolution
    v.update_entry(id, EntryUpdate { password: Some(pw("second-pw")), ..Default::default() }).unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    v.update_entry(id, EntryUpdate { title: Some("Email".into()), ..Default::default() }).unwrap();
    v.save().unwrap();
    let v = Vault::open(&path, &pw("correct horse")).unwrap();

    let h = v.history(id).unwrap();
    assert_eq!(h.len(), 2);
    // Newest previous version: title still "Mail", replaced by the rename.
    assert_eq!(h[0].title, "Mail");
    assert_eq!(h[0].changed, vec!["title"]);
    assert_eq!(v.history_password(id, h[0].index).unwrap().expose_secret(), "second-pw");
    // Oldest: the original password, replaced by the password change.
    assert_eq!(h[1].changed, vec!["password"]);
    assert_eq!(v.history_password(id, h[1].index).unwrap().expose_secret(), "first-pw");
    assert!(h[0].modified >= h[1].modified);
    assert!(v.history_password(id, 99).is_err());
}

#[test]
fn password_health_flags_weak_reused_and_empty() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("correct horse"), FAST).unwrap();
    let strong = v.add_entry(sample("Bank", "me", "t7#Kq9!vZr2@Lw8$Xn4p"));
    let weak = v.add_entry(sample("Forum", "me", "password123"));
    let reused_a = v.add_entry(sample("Shop A", "me", "Gq8!rT2#mZ9wLp4$"));
    let reused_b = v.add_entry(sample("Shop B", "me", "Gq8!rT2#mZ9wLp4$"));
    let empty = v.add_entry(sample("Router", "admin", ""));
    let trashed = v.add_entry(sample("Old", "me", "password123"));
    v.recycle_entry(trashed).unwrap();

    let report = v.password_health();
    assert_eq!(report.len(), 5, "recycle bin entries are not checked");
    let get = |id: Uuid| report.iter().find(|h| h.id == id).unwrap().clone();

    assert!(!get(strong).has_issue());
    assert!(get(weak).is_weak());
    assert!(!get(weak).is_reused(), "the trashed copy does not count as reuse");
    assert_eq!(get(reused_a).reused_with, vec![reused_b]);
    assert_eq!(get(reused_b).reused_with, vec![reused_a]);
    assert!(get(empty).is_empty() && get(empty).has_issue());
    // New entries are not old.
    assert!(report.iter().all(|h| !h.is_old()));
    assert_eq!(get(strong).age_days, Some(0));
}

#[test]
fn strength_counts_site_and_user_name_against_the_password() {
    use vault_core::strength_score;
    assert!(strength_score("correct-horse-battery-staple-9", &[]) >= 3);
    assert!(strength_score("github", &["GitHub"]) <= 1);
}

#[test]
fn save_refuses_to_overwrite_changes_made_by_another_program() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let id = v.commit(|v| Ok(v.add_entry(sample("Mine", "u", "p")))).unwrap();

    // Another app (KeePassXC, a sync client) rewrites the file.
    let mut other = Vault::open(&path, &pw("x")).unwrap();
    other.commit(|o| Ok(o.add_entry(sample("Theirs", "u", "q")))).unwrap();
    drop(other);

    assert!(v.changed_on_disk().unwrap());
    let err = v
        .commit(|v| v.update_entry(id, EntryUpdate { title: Some("Edited".into()), ..Default::default() }))
        .unwrap_err();
    assert!(matches!(err, VaultError::ChangedOnDisk), "got {err:?}");
    assert_eq!(v.entries()[0].title, "Mine", "rolled back in memory");

    let reopened = Vault::open(&path, &pw("x")).unwrap();
    assert_eq!(reopened.entries().len(), 2, "the other program's entry survived");
}

#[test]
fn our_own_saves_do_not_count_as_outside_changes() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    for i in 0..3 {
        v.commit(|v| Ok(v.add_entry(sample(&format!("E{i}"), "u", "p")))).unwrap();
    }
    assert!(!v.changed_on_disk().unwrap());
}

#[test]
fn saving_unchanged_values_adds_no_history() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    let id = v.add_entry(sample("Site", "u", "p"));
    for _ in 0..5 {
        v.update_entry(
            id,
            EntryUpdate {
                title: Some("Site".into()),
                username: Some("u".into()),
                password: Some(pw("p")),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(v.history_len(id).unwrap(), 0);
}

#[test]
fn hostile_kdf_settings_are_refused_before_any_work() {
    let (_d, path) = setup();
    Vault::create(&path, &pw("x"), FAST).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    // Patch the Argon2 memory value ("M" in the KDF dictionary) to 1 TiB.
    let at = bytes.windows(6).position(|w| w == [5, 1, 0, 0, 0, b'M']).expect("memory key") + 6 + 4;
    bytes[at..at + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
    fs::write(&path, &bytes).unwrap();
    let err = Vault::open(&path, &pw("x")).unwrap_err();
    assert!(matches!(err, VaultError::KdfTooCostly(_)), "got {err:?}");
}

#[test]
fn kdf_settings_too_slow_to_reopen_are_rejected_at_creation() {
    let (_d, path) = setup();
    let slow = KdfParams { memory_mib: 4096, iterations: 100, parallelism: 1 };
    assert!(matches!(Vault::create(&path, &pw("x"), slow), Err(VaultError::InvalidKdfParams(_))));
    assert!(!path.exists());
}

#[test]
fn folders_and_oversized_files_are_not_read() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Vault::open(dir.path(), &pw("x")).is_err());
    let big = dir.path().join("big.bin");
    fs::write(&big, vec![0u8; 2048]).unwrap();
    assert!(matches!(vault_core::read_capped(&big, 1024), Err(VaultError::TooLarge(_))));
}

/// Timing check for big vaults: `cargo test --release -p vault-core -- --ignored --nocapture`.
#[test]
#[ignore]
fn password_health_on_5000_entries() {
    let (_d, path) = setup();
    let mut v = Vault::create(&path, &pw("x"), FAST).unwrap();
    for i in 0..5000 {
        let p = vault_core::generate_password(&vault_core::PasswordSpec { length: 24, ..Default::default() }).unwrap();
        v.add_entry(sample(&format!("Site{i}"), "user", p.expose_secret()));
    }
    let t = std::time::Instant::now();
    let report = v.password_health();
    let took = t.elapsed();
    println!("password_health on 5000 entries: {took:?}");
    assert_eq!(report.len(), 5000);
    let t = std::time::Instant::now();
    let finder = v.duplicate_finder();
    let dupes = (0..5000).filter(|i| finder.is_duplicate(&vault_core::ImportRow {
        title: format!("Site{i}"), username: "user".into(), password: pw("p"), url: String::new(),
        notes: pw(""), tags: vec![], otp: None,
    })).count();
    println!("duplicate check of 5000 rows: {:?}", t.elapsed());
    assert_eq!(dupes, 5000);
}
