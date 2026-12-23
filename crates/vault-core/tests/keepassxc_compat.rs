//! Compatibility with files written by KeePassXC (see tests/fixtures/README.md).

use std::{fs, path::PathBuf};

use vault_core::{ExposeSecret, KdfParams, NewEntry, SecretString, Vault, VaultError};

const FAST: KdfParams = KdfParams { memory_mib: 16, iterations: 1, parallelism: 1 };

fn pw() -> SecretString {
    SecretString::from("Test-Master-1".to_owned())
}

/// Copy a fixture into a temp dir so tests never modify the original.
fn fixture(name: &str) -> (tempfile::TempDir, PathBuf) {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join(name);
    fs::copy(src, &dst).unwrap();
    (dir, dst)
}

fn pass_of(v: &Vault, title: &str) -> String {
    let e = v.entries().into_iter().find(|e| e.title == title).unwrap();
    v.password(e.id).unwrap().expose_secret().to_owned()
}

#[test]
fn reads_keepassxc_kdbx3_vault_with_nested_group() {
    let (_d, path) = fixture("keepassxc-kdbx3.kdbx");
    let v = Vault::open(&path, &pw()).unwrap();
    assert!(v.needs_format_upgrade());
    assert_eq!(v.kdf_params(), None, "AES-KDF, not Argon2id");

    let list = v.entries();
    assert_eq!(list.len(), 2);
    let netflix = list.iter().find(|e| e.title == "Netflix").unwrap();
    assert_eq!(netflix.group, "Personal");
    assert_eq!(netflix.username, "carol");
    assert_eq!(pass_of(&v, "Mail"), "kx-Secret-42");
    assert_eq!(pass_of(&v, "Netflix"), "nested-pw");
}

#[test]
fn kdbx3_save_requires_explicit_upgrade_and_leaves_file_untouched() {
    let (_d, path) = fixture("keepassxc-kdbx3.kdbx");
    let before = fs::read(&path).unwrap();
    let mut v = Vault::open(&path, &pw()).unwrap();
    v.add_entry(NewEntry {
        title: "New".into(),
        username: "u".into(),
        password: SecretString::from("p".to_owned()),
        url: String::new(),
        notes: SecretString::from(String::new()),
        tags: vec![],
    });
    assert!(matches!(v.save(), Err(VaultError::NeedsFormatUpgrade)));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn kdbx3_upgrade_keeps_all_data_and_backs_up_original() {
    let (dir, path) = fixture("keepassxc-kdbx3.kdbx");
    let original = fs::read(&path).unwrap();

    let mut v = Vault::open(&path, &pw()).unwrap();
    v.upgrade_format(FAST).unwrap();
    assert!(!v.needs_format_upgrade());
    let id = v.add_entry(NewEntry {
        title: "Added".into(),
        username: "dave".into(),
        password: SecretString::from("ours-pw-9".to_owned()),
        url: String::new(),
        notes: SecretString::from(String::new()),
        tags: vec![],
    });
    v.save().unwrap();
    drop(v);

    let v = Vault::open(&path, &pw()).unwrap();
    assert_eq!(v.kdf_params(), Some(FAST));
    assert_eq!(v.entries().len(), 3);
    assert_eq!(pass_of(&v, "Mail"), "kx-Secret-42");
    assert_eq!(pass_of(&v, "Netflix"), "nested-pw");
    assert_eq!(v.password(id).unwrap().expose_secret(), "ours-pw-9");
    let netflix = v.entries().into_iter().find(|e| e.title == "Netflix").unwrap();
    assert_eq!(netflix.group, "Personal", "group structure survives the upgrade");

    // The pre-upgrade KDBX 3 file is preserved byte-for-byte as the oldest backup.
    let backups: Vec<Vec<u8>> = (1..=3)
        .map(|n| dir.path().join(format!("keepassxc-kdbx3.kdbx.bak{n}")))
        .filter(|p| p.exists())
        .map(|p| fs::read(p).unwrap())
        .collect();
    assert!(backups.contains(&original));
}

#[test]
fn reads_and_resaves_vault_edited_by_keepassxc() {
    let (_d, path) = fixture("ours-edited-by-keepassxc.kdbx");
    let mut v = Vault::open(&path, &pw()).unwrap();
    assert!(!v.needs_format_upgrade());
    assert_eq!(pass_of(&v, "GitHub"), "edited-by-kx");
    assert_eq!(pass_of(&v, "Bank"), "unicode-ü-密码-🔑");

    v.save().unwrap();
    let v = Vault::open(&path, &pw()).unwrap();
    assert_eq!(pass_of(&v, "GitHub"), "edited-by-kx");
    // KeePassXC kept the previous version in history when it edited the entry.
    let gh = v.entries().into_iter().find(|e| e.title == "GitHub").unwrap();
    assert!(v.history_len(gh.id).unwrap() >= 1);
}
