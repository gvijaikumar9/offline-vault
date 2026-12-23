//! Interactive test console for vault-core (stand-in until the Tauri UI exists).
//! Run: cargo run --release --example vault_cli -p vault-core [-- <vault path>]
use std::{
    io::{self, Write},
    path::PathBuf,
    thread,
    time::Duration,
};

use vault_core::{
    EntrySummary, EntryUpdate, ExposeSecret, KdfParams, NewEntry, PasswordSpec, SecretString,
    Vault, VaultError, generate_password,
};

const CLIPBOARD_CLEAR_SECS: u64 = 20;

fn main() {
    if let Err(e) = run() {
        eprintln!("\nError: {e}");
        pause();
    }
}

fn run() -> vault_core::Result<()> {
    println!("=== Offline Vault - test console ===\n");
    let default = dirs_default();
    let path = match std::env::args().nth(1) {
        Some(p) => PathBuf::from(p),
        None => {
            let p = ask(&format!("Vault file [{}]: ", default.display()));
            if p.is_empty() { default } else { PathBuf::from(p) }
        }
    };

    let mut vault = if path.exists() {
        unlock(&path)?
    } else {
        create(&path)?
    };

    if vault.needs_format_upgrade() {
        println!("\nThis vault uses the older KDBX 3 format. It can be read, but not saved.");
        if ask("Upgrade it to KDBX 4 / Argon2id now? (original kept as .bak1) [y/N]: ").eq_ignore_ascii_case("y") {
            println!("Upgrading...");
            vault.upgrade_format(KdfParams::default())?;
            println!("Upgraded.");
        }
    }

    println!("\nUnlocked {} ({} entries). Type 'help' for commands.", path.display(), vault.entries().len());
    let mut last_list: Vec<EntrySummary> = vault.entries();

    loop {
        let line = ask("\nvault> ");
        let (cmd, arg) = line.split_once(' ').map_or((line.as_str(), ""), |(c, a)| (c, a.trim()));
        let result = match cmd {
            "" => Ok(()),
            "help" | "?" => { help(); Ok(()) }
            "list" | "ls" => { last_list = vault.entries(); print_list(&last_list); Ok(()) }
            "search" | "find" => { last_list = vault.search(arg); print_list(&last_list); Ok(()) }
            "show" => pick(&last_list, arg).map(|e| show(&vault, e, false)),
            "reveal" => pick(&last_list, arg).map(|e| show(&vault, e, true)),
            "copy" => pick(&last_list, arg).and_then(|e| copy(&vault, e)),
            "add" => add(&mut vault).map(|_| last_list = vault.entries()),
            "edit" => pick(&last_list, arg).cloned().and_then(|e| edit(&mut vault, &e)).map(|_| last_list = vault.entries()),
            "del" | "delete" => pick(&last_list, arg).cloned().and_then(|e| delete(&mut vault, &e)).map(|_| last_list = vault.entries()),
            "gen" => generate(arg),
            "passwd" => change_master(&mut vault),
            "info" => { info(&vault); Ok(()) }
            "lock" | "quit" | "exit" | "q" => break,
            other => { println!("Unknown command '{other}'. Type 'help'."); Ok(()) }
        };
        if let Err(e) = result {
            println!("! {e}");
        }
    }

    drop(vault); // wipes the master key
    clear_clipboard_now();
    println!("Locked. Master key wiped from memory.");
    pause();
    Ok(())
}

fn dirs_default() -> PathBuf {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).unwrap_or_default();
    PathBuf::from(home).join("Documents").join("OfflineVault-test").join("my-test.kdbx")
}

fn unlock(path: &PathBuf) -> vault_core::Result<Vault> {
    for attempt in 1..=3 {
        let pw = secret("Master password: ");
        println!("Unlocking (Argon2id)...");
        match Vault::open(path, &pw) {
            Ok(v) => return Ok(v),
            Err(VaultError::WrongPassword) if attempt < 3 => println!("Wrong password, try again."),
            Err(e) => return Err(e),
        }
    }
    Err(VaultError::WrongPassword)
}

fn create(path: &PathBuf) -> vault_core::Result<Vault> {
    println!("No vault at {} - creating a new one.", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let pw = loop {
        let a = secret("New master password: ");
        let b = secret("Repeat master password: ");
        if a.expose_secret() != b.expose_secret() {
            println!("Passwords don't match.");
        } else if a.expose_secret().chars().count() < 8 {
            println!("Use at least 8 characters.");
        } else {
            break a;
        }
    };
    println!("Tuning key derivation for this machine (~0.5 s unlock)...");
    let kdf = KdfParams::calibrate(Duration::from_millis(500), 64, 2)?;
    println!("Using Argon2id {kdf:?}");
    let v = Vault::create(path, &pw, kdf)?;
    println!("Created.");
    Ok(v)
}

fn help() {
    println!(
        "  list              list entries (numbered)
  search <text>     filter by title / user / url / tag
  show <n>          show entry n (password hidden)
  reveal <n>        show entry n including password
  copy <n>          copy password to clipboard (cleared after {CLIPBOARD_CLEAR_SECS}s)
  add               add an entry
  edit <n>          edit entry n (Enter keeps a value)
  del <n>           delete entry n
  gen [length]      generate a password
  passwd            change master password
  info              vault file + encryption settings
  lock              lock and exit
Changes are saved immediately (with backups next to the file)."
    );
}

fn print_list(list: &[EntrySummary]) {
    if list.is_empty() {
        println!("  (no entries)");
    }
    for (i, e) in list.iter().enumerate() {
        println!("  {:>3}. {:<24} {:<24} [{}]", i + 1, e.title, e.username, e.group);
    }
}

fn pick<'a>(list: &'a [EntrySummary], arg: &str) -> vault_core::Result<&'a EntrySummary> {
    arg.parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| list.get(i))
        .ok_or(VaultError::InvalidGeneratorSpec("give an entry number from the last list, e.g. 'show 1'"))
}

fn show(v: &Vault, e: &EntrySummary, reveal: bool) {
    println!("  Title:    {}", e.title);
    println!("  User:     {}", e.username);
    if reveal {
        if let Ok(p) = v.password(e.id) {
            println!("  Password: {}", p.expose_secret());
        }
    } else {
        println!("  Password: ********  (use 'reveal' or 'copy')");
    }
    println!("  URL:      {}", e.url);
    println!("  Group:    {}", e.group);
    println!("  Tags:     {}", e.tags.join(", "));
    if let Ok(n) = v.notes(e.id)
        && !n.expose_secret().is_empty()
    {
        println!("  Notes:    {}", n.expose_secret());
    }
    if let Ok(h) = v.history_len(e.id) {
        println!("  History:  {h} previous version(s)");
    }
}

fn copy(v: &Vault, e: &EntrySummary) -> vault_core::Result<()> {
    let pw = v.password(e.id)?;
    let mut cb = arboard::Clipboard::new().map_err(|e| VaultError::Io(io::Error::other(e.to_string())))?;
    cb.set_text(pw.expose_secret().to_owned())
        .map_err(|e| VaultError::Io(io::Error::other(e.to_string())))?;
    println!("Password for '{}' copied. Clipboard clears in {CLIPBOARD_CLEAR_SECS}s.", e.title);
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(CLIPBOARD_CLEAR_SECS));
        if let Ok(mut cb) = arboard::Clipboard::new() {
            // Only clear if it still holds our password (don't wipe something else the user copied).
            if cb.get_text().map(|t| t == pw.expose_secret()).unwrap_or(false) {
                let _ = cb.set_text(String::new());
            }
        }
    });
    Ok(())
}

fn clear_clipboard_now() {
    // Simple approach for the test console: always clear on exit.
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(String::new());
    }
}

fn read_new_password() -> vault_core::Result<SecretString> {
    let p = secret("Password (Enter = generate one): ");
    if !p.expose_secret().is_empty() {
        return Ok(p);
    }
    let g = generate_password(&PasswordSpec::default())?;
    println!("Generated a 20-character password (see it with 'reveal').");
    Ok(g)
}

fn add(v: &mut Vault) -> vault_core::Result<()> {
    let title = ask("Title: ");
    if title.is_empty() {
        println!("Cancelled.");
        return Ok(());
    }
    let username = ask("User name: ");
    let password = read_new_password()?;
    let url = ask("URL: ");
    let notes = SecretString::from(ask("Notes: "));
    let tags = split_tags(&ask("Tags (comma separated): "));
    v.add_entry(NewEntry { title, username, password, url, notes, tags });
    v.save()?;
    println!("Saved.");
    Ok(())
}

fn edit(v: &mut Vault, e: &EntrySummary) -> vault_core::Result<()> {
    let keep = |s: String| if s.is_empty() { None } else { Some(s) };
    let title = keep(ask(&format!("Title [{}]: ", e.title)));
    let username = keep(ask(&format!("User name [{}]: ", e.username)));
    let pw = secret("New password (Enter = keep, 'gen' = generate): ");
    let password = match pw.expose_secret() {
        "" => None,
        "gen" => Some(generate_password(&PasswordSpec::default())?),
        _ => Some(pw),
    };
    let url = keep(ask(&format!("URL [{}]: ", e.url)));
    let tags = keep(ask(&format!("Tags [{}]: ", e.tags.join(", ")))).map(|t| split_tags(&t));
    v.update_entry(e.id, EntryUpdate { title, username, password, url, notes: None, tags })?;
    v.save()?;
    println!("Saved (previous version kept in history).");
    Ok(())
}

fn delete(v: &mut Vault, e: &EntrySummary) -> vault_core::Result<()> {
    if ask(&format!("Delete '{}'? [y/N]: ", e.title)).eq_ignore_ascii_case("y") {
        v.delete_entry(e.id)?;
        v.save()?;
        println!("Deleted.");
    }
    Ok(())
}

fn generate(arg: &str) -> vault_core::Result<()> {
    let length = arg.parse().unwrap_or(20);
    let spec = PasswordSpec { length, ..Default::default() };
    let p = generate_password(&spec)?;
    println!("  {}   (~{:.0} bits)", p.expose_secret(), spec.entropy_bits());
    Ok(())
}

fn change_master(v: &mut Vault) -> vault_core::Result<()> {
    let a = secret("New master password: ");
    let b = secret("Repeat: ");
    if a.expose_secret() != b.expose_secret() {
        println!("Passwords don't match; nothing changed.");
        return Ok(());
    }
    v.change_master_password(&a)?;
    println!("Master password changed and saved.");
    Ok(())
}

fn info(v: &Vault) {
    println!("  File:     {}", v.path().display());
    println!("  Format:   {}", if v.needs_format_upgrade() { "KDBX 3 (read-only until upgraded)" } else { "KDBX 4" });
    match v.kdf_params() {
        Some(k) => println!("  KDF:      Argon2id, {} MiB, {} iterations, {} lanes", k.memory_mib, k.iterations, k.parallelism),
        None => println!("  KDF:      not Argon2id (older KeePass setting)"),
    }
    println!("  Entries:  {}", v.entries().len());
}

fn split_tags(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect()
}

fn ask(prompt: &str) -> String {
    print!("{prompt}");
    io::stdout().flush().ok();
    let mut s = String::new();
    io::stdin().read_line(&mut s).ok();
    s.trim().to_owned()
}

fn secret(prompt: &str) -> SecretString {
    SecretString::from(rpassword::prompt_password(prompt).unwrap_or_default())
}

fn pause() {
    ask("\nPress Enter to close.");
}
