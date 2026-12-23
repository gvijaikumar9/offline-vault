//! Interop helper for testing against KeePassXC.
//! Master password comes from the VAULT_PW environment variable.
//!
//!   cargo run --example interop -- create <path>   # new vault with 2 sample entries
//!   cargo run --example interop -- dump <path>     # print entries incl. passwords
//!   cargo run --example interop -- add <path> <title> <user> <pass>
use std::env;

use vault_core::{ExposeSecret, KdfParams, NewEntry, SecretString, Vault};

fn main() -> vault_core::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let pw = SecretString::from(env::var("VAULT_PW").expect("set VAULT_PW"));
    let entry = |t: &str, u: &str, p: &str| NewEntry {
        title: t.into(),
        username: u.into(),
        password: SecretString::from(p.to_owned()),
        url: format!("https://{}.example", t.to_lowercase()),
        notes: SecretString::from(format!("notes for {t}")),
        tags: vec!["interop".into()],
    };

    match args.first().map(String::as_str) {
        Some("create") => {
            let mut v = Vault::create(&args[1], &pw, KdfParams::default())?;
            v.add_entry(entry("GitHub", "octo", "gh-Pa$$w0rd!"));
            v.add_entry(entry("Bank", "alice", "unicode-ü-密码-🔑"));
            v.save()?;
            println!("created {}", args[1]);
        }
        Some("add") => {
            let mut v = Vault::open(&args[1], &pw)?;
            v.add_entry(entry(&args[2], &args[3], &args[4]));
            v.save()?;
            println!("added {}", args[2]);
        }
        Some("upgrade") => {
            let mut v = Vault::open(&args[1], &pw)?;
            v.upgrade_format(KdfParams::default())?;
            println!("upgraded {} to KDBX 4 / Argon2id", args[1]);
        }
        Some("dump") => {
            let v = Vault::open(&args[1], &pw)?;
            println!("kdf: {:?}", v.kdf_params());
            for e in v.entries() {
                println!(
                    "{} | user={} | url={} | group={} | tags={:?} | pass={} | notes={}",
                    e.title,
                    e.username,
                    e.url,
                    e.group,
                    e.tags,
                    v.password(e.id)?.expose_secret(),
                    v.notes(e.id)?.expose_secret()
                );
            }
        }
        _ => eprintln!("usage: interop create|dump|add <path> ..."),
    }
    Ok(())
}
