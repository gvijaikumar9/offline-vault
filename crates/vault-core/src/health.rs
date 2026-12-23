//! Password health: weak, reused, old and missing passwords.
//!
//! Everything runs here, in Rust. The report contains entry ids, scores and
//! counts, never a password, so the UI can show problems without seeing secrets.

use std::collections::HashMap;

use keepass::db::{Entry, fields};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::vault::Vault;

/// Passwords older than this are reported as "old".
pub const OLD_AFTER_DAYS: i64 = 365;
/// Scores below this (zxcvbn 0-4) are reported as "weak".
pub const WEAK_BELOW: u8 = 3;
/// zxcvbn gets slow on very long input; anything this long is strong anyway.
const MAX_CHECKED_LEN: usize = 100;

/// Health of one entry's password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordHealth {
    /// Entry id.
    pub id: Uuid,
    /// zxcvbn score, 0 (very weak) to 4 (very strong). `None` when the password is empty.
    pub score: Option<u8>,
    /// Other entries that use exactly the same password.
    pub reused_with: Vec<Uuid>,
    /// Days since the current password was set, if the file records it.
    pub age_days: Option<i64>,
}

impl PasswordHealth {
    /// No password at all.
    pub fn is_empty(&self) -> bool {
        self.score.is_none()
    }
    /// Easy to guess (zxcvbn score below 3).
    pub fn is_weak(&self) -> bool {
        self.score.is_some_and(|s| s < WEAK_BELOW)
    }
    /// The same password is used by another entry.
    pub fn is_reused(&self) -> bool {
        !self.reused_with.is_empty()
    }
    /// Not changed in over a year.
    pub fn is_old(&self) -> bool {
        self.age_days.is_some_and(|d| d > OLD_AFTER_DAYS)
    }
    /// Any problem at all.
    pub fn has_issue(&self) -> bool {
        self.is_empty() || self.is_weak() || self.is_reused() || self.is_old()
    }
}

/// zxcvbn score (0-4) of a password. Site name and user name count against
/// it, so "github2024" on the GitHub entry scores low.
pub fn strength_score(password: &str, hints: &[&str]) -> u8 {
    let checked: Zeroizing<String> = Zeroizing::new(password.chars().take(MAX_CHECKED_LEN).collect());
    u8::from(zxcvbn::zxcvbn(&checked, hints).score())
}

struct Row {
    id: Uuid,
    password: Zeroizing<String>,
    hints: [String; 3],
    set_at: Option<i64>,
}

impl Vault {
    /// Check every entry outside the recycle bin. Entries in the same order as [`Vault::entries`].
    pub fn password_health(&self) -> Vec<PasswordHealth> {
        let now = unix_now();
        let mut rows: Vec<Row> = Vec::new();
        self.for_each_entry(|e| {
            let get = |k: &str| e.get(k).unwrap_or_default().to_owned();
            rows.push(Row {
                id: e.id().uuid(),
                password: Zeroizing::new(get(fields::PASSWORD)),
                hints: [get(fields::TITLE), get(fields::USERNAME), host_of(&get(fields::URL)).to_owned()],
                set_at: password_set_at(e),
            });
        });

        // Group entries by identical password (in memory only).
        let mut by_password: HashMap<&str, Vec<Uuid>> = HashMap::new();
        for r in rows.iter().filter(|r| !r.password.is_empty()) {
            by_password.entry(r.password.as_str()).or_default().push(r.id);
        }

        rows.iter()
            .map(|r| {
                let empty = r.password.is_empty();
                let score = (!empty).then(|| {
                    let hints: Vec<&str> = r.hints.iter().map(String::as_str).filter(|h| !h.is_empty()).collect();
                    strength_score(&r.password, &hints)
                });
                let reused_with = if empty {
                    Vec::new()
                } else {
                    by_password[r.password.as_str()].iter().copied().filter(|o| *o != r.id).collect()
                };
                let age_days = r.set_at.map(|t| (now - t).max(0) / 86_400);
                PasswordHealth { id: r.id, score, reused_with, age_days }
            })
            .collect()
    }
}
/// When the current password was set: the oldest saved version, going back
/// from the current one, that still had this password.
fn password_set_at(entry: &Entry) -> Option<i64> {
    let pw = entry.get(fields::PASSWORD);
    let mut set_at = entry.times.last_modification;
    if let Some(history) = &entry.history {
        let mut versions: Vec<&Entry> = history.get_entries().iter().collect();
        versions.sort_by_key(|v| std::cmp::Reverse(v.times.last_modification));
        let mut found_change = false;
        for v in versions {
            if v.get(fields::PASSWORD) != pw {
                found_change = true;
                break;
            }
            set_at = v.times.last_modification.or(set_at);
        }
        if !found_change {
            // Every kept version has this password: it dates from when the entry was made.
            set_at = entry.times.creation.or(set_at);
        }
    } else if entry.times.creation.is_some() {
        // Never edited: the password is as old as the entry.
        set_at = entry.times.creation.or(set_at);
    }
    set_at.map(|t| t.and_utc().timestamp())
}

fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#', ':']).next().unwrap_or("")
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}
