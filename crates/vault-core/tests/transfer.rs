use vault_core::{
    CsvFormat, ExportFormat, ExposeSecret, KdfParams, OTP_FIELD, SecretString, Vault, VaultError, parse_import_csv,
};

const FAST: KdfParams = KdfParams { memory_mib: 16, iterations: 1, parallelism: 1 };

fn vault() -> (tempfile::TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::create(dir.path().join("t.kdbx"), &SecretString::from("pw-123456".to_string()), FAST).unwrap();
    (dir, v)
}

#[test]
fn bitwarden_csv() {
    let csv = "\u{feff}folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
        Work/Email,1,login,Work mail,\"line one\nline two\",\"pin: 1234\",0,\"https://mail.example.com,https://alt.example.com\",me@example.com,s3cret!,JBSWY3DPEHPK3PXP\n\
        ,,note,Wifi notes,The code is on the router,,0,,,,\n\
        ,,card,My card,,,0,,,,\n";
    let p = parse_import_csv(csv.as_bytes()).unwrap();
    assert_eq!(p.format, CsvFormat::Bitwarden);
    assert_eq!(p.rows.len(), 2);
    assert_eq!(p.skipped, 1, "card rows are skipped");
    let r = &p.rows[0];
    assert_eq!(r.title, "Work mail");
    assert_eq!(r.username, "me@example.com");
    assert_eq!(r.password.expose_secret(), "s3cret!");
    assert_eq!(r.url, "https://mail.example.com");
    assert_eq!(r.tags, vec!["Email".to_string(), "favorite".to_string()]);
    assert!(r.notes.expose_secret().starts_with("line one\nline two"));
    assert!(r.notes.expose_secret().contains("pin: 1234"));
    assert_eq!(r.otp.as_ref().unwrap().expose_secret(), "otpauth://totp/Workmail?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(p.rows[1].title, "Wifi notes");
}

#[test]
fn one_password_csv() {
    let csv = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
        GitHub,https://github.com,octo,gh-pass,otpauth://totp/GitHub:octo?secret=ABC,true,false,dev;code,Main account\n";
    let p = parse_import_csv(csv.as_bytes()).unwrap();
    assert_eq!(p.format, CsvFormat::OnePassword);
    let r = &p.rows[0];
    assert_eq!(r.tags, vec!["dev", "code", "favorite"]);
    assert_eq!(r.otp.as_ref().unwrap().expose_secret(), "otpauth://totp/GitHub:octo?secret=ABC");
}

#[test]
fn chrome_csv_uses_host_when_name_is_blank() {
    let csv = "name,url,username,password,note\n\
        ,https://www.shop.example/login,buyer,pw1,\n\
        Bank,https://bank.example,saver,pw2,joint account\n";
    let p = parse_import_csv(csv.as_bytes()).unwrap();
    assert_eq!(p.format, CsvFormat::Chrome);
    assert_eq!(p.rows[0].title, "shop.example");
    assert_eq!(p.rows[1].notes.expose_secret(), "joint account");
}

#[test]
fn unknown_columns_are_refused_clearly() {
    let err = parse_import_csv(b"foo,bar\n1,2\n").unwrap_err();
    assert!(matches!(err, VaultError::Import(m) if m.contains("foo, bar")));
}

#[test]
fn export_then_import_round_trips_and_detects_duplicates() {
    let (_d, mut v) = vault();
    let csv = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
        GitHub,https://github.com,octo,gh-pass,otpauth://totp/x?secret=ABC,true,false,dev,\"multi\nline, with comma\"\n\
        Mail,https://mail.example,me,mail-pass,,false,false,,\n";
    let rows = parse_import_csv(csv.as_bytes()).unwrap().rows;
    assert!(rows.iter().all(|r| !v.is_duplicate(r)));
    assert_eq!(v.import_rows(rows), 2);

    for format in [ExportFormat::KeePassXc, ExportFormat::Bitwarden, ExportFormat::Chrome] {
        let (bytes, n) = v.export_csv(format).unwrap();
        assert_eq!(n, 2);
        let back = parse_import_csv(&bytes).unwrap();
        assert_eq!(back.rows.len(), 2, "{format:?}");
        let gh = back.rows.iter().find(|r| r.title == "GitHub").unwrap();
        assert_eq!(gh.password.expose_secret(), "gh-pass", "{format:?}");
        assert_eq!(gh.notes.expose_secret(), "multi\nline, with comma", "{format:?}");
        // Everything re-imported is recognised as already present.
        assert!(back.rows.iter().all(|r| v.is_duplicate(r)), "{format:?}");
        if format != ExportFormat::Chrome {
            assert_eq!(gh.otp.as_ref().unwrap().expose_secret(), "otpauth://totp/x?secret=ABC", "{format:?}");
        }
    }
    // KeePassXC export keeps tags and the favorite marker is preserved via Bitwarden's column.
    let (bytes, _) = v.export_csv(ExportFormat::Bitwarden).unwrap();
    let back = parse_import_csv(&bytes).unwrap();
    assert!(back.rows.iter().find(|r| r.title == "GitHub").unwrap().tags.contains(&"favorite".to_string()));
    let _ = OTP_FIELD;
}
