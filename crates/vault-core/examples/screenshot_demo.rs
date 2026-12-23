//! Create a realistic-looking demo vault for screenshots and store listings.
//!
//! Everything is made up: "Jordan Ellis" and the Northwind Traders company are
//! fictional, and every password is random (or deliberately weak / reused, so
//! the Password health view has something to show). Dates are spread over the
//! past years so sorting, history and "old password" look like a real vault.
//!
//! Run: cargo run --release --example screenshot_demo -p vault-core -- <path>
//! Master password: from VAULT_PW, default "demo-vault-2026".
use std::path::PathBuf;

use chrono::Duration;
use keepass::{Database, DatabaseKey, db::{Entry, EntryId, History, Times}};
use vault_core::{
    EntryUpdate, ExposeSecret, KdfParams, NewEntry, PasswordSpec, SecretString, Vault, generate_password,
};

struct Sample {
    title: &'static str,
    user: &'static str,
    url: &'static str,
    tags: &'static [&'static str],
    notes: &'static str,
    /// Fixed password (weak / reused examples); `None` = strong random one.
    password: Option<&'static str>,
    /// Days since the password was last changed.
    age_days: i64,
    /// Older versions to keep in history.
    versions: usize,
}

#[allow(clippy::too_many_arguments)] // a table row, kept on one line each
const fn s(
    title: &'static str,
    user: &'static str,
    url: &'static str,
    tags: &'static [&'static str],
    notes: &'static str,
    password: Option<&'static str>,
    age_days: i64,
    versions: usize,
) -> Sample {
    Sample { title, user, url, tags, notes, password, age_days, versions }
}

const SHARED: &str = "Sunset-Rocket-48";

const SAMPLES: &[Sample] = &[
    s("Google", "jordan.ellis@gmail.com", "https://accounts.google.com", &["personal", "email", "favorite"], "Recovery phone: mobile. Backup codes printed, in the desk drawer.", None, 64, 2),
    s("Outlook (Northwind)", "j.ellis@northwindtraders.com", "https://outlook.office.com", &["work", "email", "favorite"], "", None, 23, 1),
    s("GitHub", "jordanellis-dev", "https://github.com", &["work", "code", "favorite"], "2FA with the authenticator app.\nRecovery codes saved in the fire safe.", None, 41, 3),
    s("Microsoft 365 admin", "admin@northwindtraders.onmicrosoft.com", "https://admin.microsoft.com", &["work", "cloud"], "Break-glass account. Use only if SSO is down.", None, 150, 0),
    s("Azure portal", "j.ellis@northwindtraders.com", "https://portal.azure.com", &["work", "cloud"], "", None, 23, 0),
    s("AWS console", "jordan-ellis", "https://console.aws.amazon.com", &["work", "cloud"], "Account alias: northwind-prod\nMFA: hardware key", None, 97, 1),
    s("Slack", "j.ellis@northwindtraders.com", "https://northwindtraders.slack.com", &["work"], "", None, 210, 0),
    s("Jira", "j.ellis@northwindtraders.com", "https://northwindtraders.atlassian.net", &["work"], "", None, 210, 0),
    s("Chase", "jellis84", "https://www.chase.com", &["finance", "favorite"], "Debit card ends in 4417.\nFraud line is on the back of the card.", None, 33, 2),
    s("American Express", "jordanellis", "https://www.americanexpress.com", &["finance"], "", None, 180, 0),
    s("Fidelity", "jellis.invest", "https://www.fidelity.com", &["finance"], "401(k) rollover completed in March.", None, 120, 0),
    s("PayPal", "jordan.ellis@gmail.com", "https://www.paypal.com", &["finance", "shopping"], "", None, 260, 0),
    s("Amazon", "jordan.ellis@gmail.com", "https://www.amazon.com", &["shopping", "favorite"], "Prime renews in March.", None, 75, 1),
    s("eBay", "jordan_e", "https://www.ebay.com", &["shopping"], "", Some("ebay2019!"), 810, 0),
    s("Netflix", "jordan.ellis@gmail.com", "https://www.netflix.com", &["streaming", "family"], "Family plan, 4 screens.\nProfiles: Jordan, Sam, Kids.", Some(SHARED), 300, 0),
    s("Spotify", "jordanellis", "https://open.spotify.com", &["streaming"], "Duo plan with Sam.", Some(SHARED), 300, 0),
    s("Disney+", "jordan.ellis@gmail.com", "https://www.disneyplus.com", &["streaming", "family"], "", Some(SHARED), 290, 0),
    s("Delta SkyMiles", "9031447720", "https://www.delta.com", &["travel"], "Gold Medallion through January.", None, 140, 0),
    s("Marriott Bonvoy", "jordan.ellis@gmail.com", "https://www.marriott.com", &["travel"], "", None, 330, 0),
    s("Airbnb", "jordan.ellis@gmail.com", "https://www.airbnb.com", &["travel"], "", None, 95, 0),
    s("Home Wi-Fi", "", "", &["home", "network"], "SSID: Ellis-Home-5G\nGuest network: Ellis-Guest (password on the fridge)", None, 400, 0),
    s("Router admin", "admin", "http://192.168.1.1", &["home", "network"], "Firmware updated in spring.", Some("admin1234"), 560, 0),
    s("Dominion Energy", "jellis-home", "https://www.dominionenergy.com", &["home", "bills"], "Autopay on the 5th.", None, 220, 0),
    s("Verizon", "jordan.ellis@gmail.com", "https://www.verizon.com", &["bills"], "Account PIN is in the password field.\nPort-out PIN set.", None, 60, 1),
    s("Kaiser Permanente", "jellis1984", "https://healthy.kaiserpermanente.org", &["health"], "Member ID on the insurance card.", None, 190, 0),
    s("CVS Pharmacy", "jordan.ellis@gmail.com", "https://www.cvs.com", &["health"], "", None, 640, 0),
    s("LinkedIn", "jordan.ellis@gmail.com", "https://www.linkedin.com", &["social"], "", None, 45, 0),
    s("Reddit", "quiet_compiler", "https://www.reddit.com", &["social"], "", None, 720, 0),
    s("Dropbox", "jordan.ellis@gmail.com", "https://www.dropbox.com", &["personal", "cloud"], "Family photos backup.", None, 905, 0),
    s("Steam", "jordanplays", "https://store.steampowered.com", &["games"], "Steam Guard on the phone app.", None, 160, 0),
    s("Fairfax County Library", "29011003451879", "https://www.fairfaxcounty.gov/library", &["personal"], "PIN is the password.", Some("4417"), 480, 0),
    s("Office alarm code", "", "", &["work"], "Code changes every quarter; ask facilities for the current one.", Some(""), 30, 0),
];

/// Moved to the Recycle Bin, so that view has something in it.
const TRASHED: &[(&str, &str, &str, i64)] = &[
    ("Yahoo Mail (old)", "jellis84@yahoo.com", "https://mail.yahoo.com", 2),
    ("MySpace", "jordan_e", "https://myspace.com", 9),
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(std::env::args().nth(1).ok_or("usage: screenshot_demo <path>")?);
    let pw = std::env::var("VAULT_PW").unwrap_or_else(|_| "demo-vault-2026".into());
    let secret = SecretString::from(pw.clone());
    if path.exists() {
        return Err(format!("{} already exists; delete it first", path.display()).into());
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }

    // 1. Build the content through the normal engine API.
    let mut v = Vault::create(&path, &secret, KdfParams::default())?;
    let strong = |len| generate_password(&PasswordSpec { length: len, ..Default::default() });
    let mut plan = Vec::new();
    for (i, sm) in SAMPLES.iter().enumerate() {
        let password = match sm.password {
            Some(p) => SecretString::from(p.to_owned()),
            None => strong(16 + (i % 3) * 4)?,
        };
        let id = v.add_entry(NewEntry {
            title: sm.title.into(),
            username: sm.user.into(),
            password,
            url: sm.url.into(),
            notes: SecretString::from(sm.notes.to_owned()),
            tags: sm.tags.iter().map(|t| (*t).to_owned()).collect(),
        });
        for _ in 0..sm.versions {
            // Older versions: the same entry with a different (older) password.
            let old = strong(14)?;
            let current = v.password(id)?;
            v.update_entry(id, EntryUpdate { password: Some(old), ..Default::default() })?;
            v.update_entry(id, EntryUpdate { password: Some(current), ..Default::default() })?;
        }
        plan.push((id, sm.age_days, i));
    }
    let mut trashed = Vec::new();
    for (title, user, url, days) in TRASHED {
        let id = v.add_entry(NewEntry {
            title: (*title).into(),
            username: (*user).into(),
            password: strong(16)?,
            url: (*url).into(),
            notes: SecretString::from(String::new()),
            tags: vec!["old".into()],
        });
        v.recycle_entry(id)?;
        trashed.push((id, *days));
    }
    v.save()?;
    drop(v);

    // 2. Back-date everything, as if the vault had been used for years.
    let key = || DatabaseKey::new().with_password(&pw);
    let mut db = Database::parse(&std::fs::read(&path)?, key())?;
    let now = Times::now();
    let ago = |d: i64| Some(now - Duration::days(d) - Duration::minutes(d * 37 % 600));
    for (id, age, i) in &plan {
        let Some(mut e) = db.entry_mut(EntryId::from_uuid(*id)) else { continue };
        let entry: &mut Entry = &mut e;
        // Versions are newest first; space them a few months apart before `age`.
        let mut versions: Vec<Entry> = entry.history.take().map(|h| h.get_entries().clone()).unwrap_or_default();
        // Each update above produced two versions (old pw, then back); keep the real older ones.
        versions.retain(|ver| ver.get("Password") != entry.get("Password"));
        let mut oldest = *age;
        for (k, ver) in versions.iter_mut().enumerate() {
            let d = age + 90 * (k as i64 + 1) + (*i as i64 * 11 % 40);
            ver.times.last_modification = ago(d);
            ver.times.creation = None;
            oldest = d;
        }
        // Never edited: created when its password was set.
        let created = if versions.is_empty() { *age } else { oldest + 30 + (*i as i64 * 53 % 200) };
        for ver in &mut versions {
            ver.times.creation = ago(created);
        }
        if !versions.is_empty() {
            let mut h = History::default();
            for ver in versions.into_iter().rev() {
                h.add_entry(ver); // inserts at the front: oldest first in, newest ends on top
            }
            entry.history = Some(h);
        }
        entry.times.creation = ago(created);
        entry.times.last_modification = ago(*age);
        entry.times.location_changed = ago(created);
    }
    for (id, days) in &trashed {
        if let Some(mut e) = db.entry_mut(EntryId::from_uuid(*id)) {
            e.times.creation = ago(1500);
            e.times.last_modification = ago(1200);
            e.times.location_changed = ago(*days);
        }
    }
    let mut out = Vec::new();
    db.save(&mut out, key())?;
    std::fs::write(&path, &out)?;

    // 3. Prove it opens and show what the Health view will report.
    let v = Vault::open(&path, &secret)?;
    let health = v.password_health();
    let count = |f: fn(&vault_core::PasswordHealth) -> bool| health.iter().filter(|h| f(h)).count();
    println!("Created {}", path.display());
    println!(
        "  {} entries, {} in the Recycle Bin, master password: {}",
        v.entries().len(),
        v.trash().len(),
        secret.expose_secret()
    );
    println!(
        "  health: {} weak, {} reused, {} old, {} without a password",
        count(|h| h.is_weak()),
        count(|h| h.is_reused()),
        count(|h| h.is_old()),
        count(|h| h.is_empty())
    );
    Ok(())
}
