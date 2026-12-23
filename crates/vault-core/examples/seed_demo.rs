//! Create a demo vault full of made-up sample entries (for UI testing).
//! Run: cargo run --release --example seed_demo -p vault-core -- <path>
//! Master password: from VAULT_PW, default "demo-vault-2026".
use std::path::PathBuf;

use vault_core::{
    EntryUpdate, KdfParams, NewEntry, PasswordSpec, SecretString, Vault, generate_password,
};

fn main() -> vault_core::Result<()> {
    let path = PathBuf::from(std::env::args().nth(1).expect("usage: seed_demo <path>"));
    let pw = SecretString::from(std::env::var("VAULT_PW").unwrap_or_else(|_| "demo-vault-2026".into()));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }

    // title, username, url, tags, notes
    let samples: &[(&str, &str, &str, &[&str], &str)] = &[
        ("GitHub", "dev.sample", "https://github.com", &["work", "code"], "2FA via authenticator app."),
        ("GitLab (self-hosted)", "jsample", "https://gitlab.example.internal", &["work", "code"], ""),
        ("Personal Email", "sample.user@example.com", "https://mail.example.com", &["personal", "email"], "Recovery phone ends in 42."),
        ("Work Email", "j.sample@company.example", "https://outlook.office.com", &["work", "email"], ""),
        ("Online Banking", "sampleuser01", "https://bank.example.com", &["finance"], "Security question: first pet = 'Biscuit'\nCustomer ID: 0000-1111"),
        ("Credit Card Portal", "sample.user", "https://cards.example.com", &["finance"], ""),
        ("Brokerage", "s.investor", "https://invest.example.com", &["finance"], "Account #: XXXX-4821"),
        ("Netflix", "sample.user@example.com", "https://www.netflix.com", &["streaming", "family"], "Family plan, 4 screens."),
        ("Spotify", "samplemusic", "https://open.spotify.com", &["streaming"], ""),
        ("YouTube Premium", "sample.user@example.com", "https://youtube.com", &["streaming"], ""),
        ("Amazon", "sample.user@example.com", "https://www.amazon.com", &["shopping"], "Prime renews in March."),
        ("eBay", "sample_buyer", "https://www.ebay.com", &["shopping"], ""),
        ("Home Wi-Fi", "", "", &["home", "network"], "SSID: SampleHome-5G\nRouter admin at 192.168.1.1"),
        ("Router Admin", "admin", "http://192.168.1.1", &["home", "network"], ""),
        ("Electricity Provider", "acct-778812", "https://power.example.com", &["home", "bills"], "Autopay on the 5th."),
        ("Mobile Carrier", "555-0100", "https://mobile.example.com", &["bills"], "Account PIN is the password."),
        ("Health Insurance", "member-55120", "https://health.example.com", &["health"], "Group #: SMPL-001"),
        ("Pharmacy", "sample.user", "https://pharmacy.example.com", &["health"], ""),
        ("Airline Miles", "FF123456789", "https://airline.example.com", &["travel"], "Status: Silver"),
        ("Hotel Rewards", "sample.traveler", "https://hotels.example.com", &["travel"], ""),
        ("Azure Portal (test tenant)", "admin@sampletenant.onmicrosoft.com", "https://portal.azure.com", &["work", "cloud"], "Test tenant only. Break-glass account stored separately."),
        ("AWS Console", "sample-iam-user", "https://console.aws.amazon.com", &["work", "cloud"], "Account alias: sample-sandbox"),
        ("Domain Registrar", "sampleowner", "https://registrar.example.com", &["web"], "Domains: example-sample.dev"),
        ("WordPress Blog Admin", "editor", "https://blog.example.com/wp-admin", &["web"], ""),
        ("A Very Long Entry Title To Check How The List Handles Overflowing Text", "someone.with.a.very.long.username@subdomain.example.com", "https://a-really-long-domain-name-for-layout-testing.example.com/login?redirect=dashboard", &["test", "layout", "overflow"], "Line 1\nLine 2\nLine 3 with a longer sentence to see how notes wrap inside the details panel when the text goes on and on."),
        ("Wi-Fi (Office Guest)", "", "", &["work", "network"], "Rotates monthly."),
        ("Library Card", "29011000123456", "https://library.example.org", &["personal"], ""),
        ("Old Forum Account", "sample_poster", "https://forum.example.net", &["old"], "No longer used, kept for reference."),
    ];

    let kdf = KdfParams::default();
    let mut v = Vault::create(&path, &pw, kdf)?;
    let mut ids = Vec::new();
    for (i, (title, user, url, tags, notes)) in samples.iter().enumerate() {
        let spec = PasswordSpec { length: 14 + (i % 4) * 4, ..Default::default() };
        ids.push(v.add_entry(NewEntry {
            title: (*title).into(),
            username: (*user).into(),
            password: generate_password(&spec)?,
            url: (*url).into(),
            notes: SecretString::from((*notes).to_owned()),
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        }));
    }
    // A few entries with previous versions, to show history.
    for &id in ids.iter().take(3) {
        for _ in 0..2 {
            v.update_entry(id, EntryUpdate { password: Some(generate_password(&PasswordSpec::default())?), ..Default::default() })?;
        }
    }
    v.save()?;
    println!("Created {} with {} entries", path.display(), ids.len());
    Ok(())
}
