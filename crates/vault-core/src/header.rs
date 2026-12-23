//! A pre-check of a KeePass file's key-derivation cost, read from the
//! unencrypted header before any work is done.
//!
//! The KDF settings come from the file itself, so a damaged or hostile file can
//! ask for terabytes of Argon2 memory or 2^60 AES rounds. Without this check,
//! opening such a file would exhaust memory or hang before the password is
//! even tested.

use crate::error::{Result, VaultError};

const SIG1: u32 = 0x9AA2_D903;
const SIG2_KDBX: u32 = 0xB54B_FB67;
const SIG2_KDB: u32 = 0xB54B_FB65;

/// Largest Argon2 memory a file may ask for (bytes): 4 GiB, KeePassXC's maximum.
pub const MAX_ARGON2_MEMORY: u64 = 4 * 1024 * 1024 * 1024;
/// Largest total Argon2 work: memory (MiB) x passes. 1 GiB x 64 or 64 MiB x 1024,
/// about a minute on a typical laptop.
pub const MAX_ARGON2_WORK: u64 = 64 * 1024;
/// Largest Argon2 lane count.
pub const MAX_ARGON2_LANES: u64 = 256;
/// Largest AES-KDF round count (several seconds to a minute on a typical CPU).
pub const MAX_AES_ROUNDS: u64 = 500_000_000;

/// Refuse a file whose key derivation would cost more than the limits above.
/// Files too short or not KeePass at all pass through: the real parser reports those.
pub(crate) fn check_kdf_cost(data: &[u8]) -> Result<()> {
    let (Some(sig1), Some(sig2)) = (u32_at(data, 0), u32_at(data, 4)) else { return Ok(()) };
    if sig1 != SIG1 {
        return Ok(());
    }
    match sig2 {
        // KeePass 1.x: transform rounds are a u32 at offset 120.
        SIG2_KDB => match u32_at(data, 120) {
            Some(rounds) => check_aes(u64::from(rounds)),
            None => Ok(()),
        },
        SIG2_KDBX => {
            let Some(major) = u16_at(data, 10) else { return Ok(()) };
            match major {
                3 => check_kdbx3(data),
                4 => check_kdbx4(data),
                _ => Ok(()),
            }
        }
        _ => Ok(()),
    }
}

/// KDBX 3: header fields are `[id: u8][len: u16][data]`; id 6 holds the AES rounds.
fn check_kdbx3(data: &[u8]) -> Result<()> {
    let mut pos = 12;
    while let (Some(&id), Some(len)) = (data.get(pos), u16_at(data, pos + 1)) {
        let start = pos + 3;
        let end = start + usize::from(len);
        let Some(value) = data.get(start..end) else { return Ok(()) };
        match id {
            0 => return Ok(()),
            6 => {
                if let Some(rounds) = u64_at(value, 0) {
                    check_aes(rounds)?;
                }
            }
            _ => {}
        }
        pos = end;
    }
    Ok(())
}

/// KDBX 4: header fields are `[id: u8][len: u32][data]`; id 11 holds the KDF
/// parameters as a variant dictionary.
fn check_kdbx4(data: &[u8]) -> Result<()> {
    let mut pos = 12;
    while let (Some(&id), Some(len)) = (data.get(pos), u32_at(data, pos + 1)) {
        let start = pos + 5;
        let Some(end) = usize::try_from(len).ok().and_then(|l| start.checked_add(l)) else {
            return Ok(());
        };
        let Some(value) = data.get(start..end) else { return Ok(()) };
        match id {
            0 => return Ok(()),
            11 => return check_kdf_dictionary(value),
            _ => {}
        }
        pos = end;
    }
    Ok(())
}

/// Variant dictionary: `[version: u16]` then items `[type: u8][klen: i32][key][vlen: i32][value]`,
/// ended by type 0. Argon2 uses keys I (passes), M (memory bytes), P (lanes); AES-KDF uses R.
fn check_kdf_dictionary(dict: &[u8]) -> Result<()> {
    let (mut passes, mut memory, mut lanes, mut rounds) = (None, None, None, None);
    let mut pos = 2;
    while let Some(&kind) = dict.get(pos) {
        if kind == 0 {
            break;
        }
        let Some(klen) = u32_at(dict, pos + 1).map(|v| v as usize) else { break };
        let kstart = pos + 5;
        let Some(key) = dict.get(kstart..kstart.saturating_add(klen)) else { break };
        let vlen_at = kstart + klen;
        let Some(vlen) = u32_at(dict, vlen_at).map(|v| v as usize) else { break };
        let vstart = vlen_at + 4;
        let Some(value) = dict.get(vstart..vstart.saturating_add(vlen)) else { break };
        let number = match (kind, value.len()) {
            (0x04, 4) => u32_at(value, 0).map(u64::from), // UInt32
            (0x05, 8) => u64_at(value, 0),                // UInt64
            _ => None,
        };
        match key {
            b"I" => passes = number,
            b"M" => memory = number,
            b"P" => lanes = number,
            b"R" => rounds = number,
            _ => {}
        }
        pos = vstart + vlen;
    }

    if let Some(r) = rounds {
        check_aes(r)?;
    }
    if let Some(m) = memory {
        if m > MAX_ARGON2_MEMORY {
            return Err(too_costly("it asks for more than 4 GiB of memory to unlock"));
        }
        let work = (m / (1024 * 1024)).max(1).saturating_mul(passes.unwrap_or(1));
        if work > MAX_ARGON2_WORK {
            return Err(too_costly("unlocking it would take an extremely long time"));
        }
    }
    if lanes.is_some_and(|p| p > MAX_ARGON2_LANES) {
        return Err(too_costly("it asks for more than 256 Argon2 lanes"));
    }
    Ok(())
}

fn check_aes(rounds: u64) -> Result<()> {
    if rounds > MAX_AES_ROUNDS {
        return Err(too_costly("its AES-KDF round count would take an extremely long time to unlock"));
    }
    Ok(())
}

fn too_costly(why: &'static str) -> VaultError {
    VaultError::KdfTooCostly(why)
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at.checked_add(2)?).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at.checked_add(4)?).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes)
}

fn u64_at(d: &[u8], at: usize) -> Option<u64> {
    d.get(at..at.checked_add(8)?).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kdbx4_with(dict_items: &[(&[u8], u8, Vec<u8>)]) -> Vec<u8> {
        let mut dict = vec![0x00, 0x01];
        for (key, kind, value) in dict_items {
            dict.push(*kind);
            dict.extend((key.len() as u32).to_le_bytes());
            dict.extend(*key);
            dict.extend((value.len() as u32).to_le_bytes());
            dict.extend(value);
        }
        dict.push(0);
        let mut f = Vec::new();
        f.extend(SIG1.to_le_bytes());
        f.extend(SIG2_KDBX.to_le_bytes());
        f.extend(0u16.to_le_bytes());
        f.extend(4u16.to_le_bytes());
        f.push(11);
        f.extend((dict.len() as u32).to_le_bytes());
        f.extend(dict);
        f.push(0);
        f.extend(0u32.to_le_bytes());
        f
    }

    #[test]
    fn normal_argon2_passes() {
        let f = kdbx4_with(&[
            (b"M", 5, (64u64 * 1024 * 1024).to_le_bytes().to_vec()),
            (b"I", 5, 3u64.to_le_bytes().to_vec()),
            (b"P", 4, 2u32.to_le_bytes().to_vec()),
        ]);
        assert!(check_kdf_cost(&f).is_ok());
    }

    #[test]
    fn huge_memory_or_work_is_refused() {
        let f = kdbx4_with(&[(b"M", 5, (1u64 << 40).to_le_bytes().to_vec())]);
        assert!(matches!(check_kdf_cost(&f), Err(VaultError::KdfTooCostly(_))));
        let f = kdbx4_with(&[
            (b"M", 5, (1024u64 * 1024 * 1024).to_le_bytes().to_vec()),
            (b"I", 5, 1000u64.to_le_bytes().to_vec()),
        ]);
        assert!(matches!(check_kdf_cost(&f), Err(VaultError::KdfTooCostly(_))));
    }

    #[test]
    fn huge_aes_rounds_are_refused() {
        let f = kdbx4_with(&[(b"R", 5, (1u64 << 60).to_le_bytes().to_vec())]);
        assert!(matches!(check_kdf_cost(&f), Err(VaultError::KdfTooCostly(_))));
    }

    #[test]
    fn garbage_and_truncated_input_never_panics() {
        assert!(check_kdf_cost(&[]).is_ok());
        assert!(check_kdf_cost(b"not a vault").is_ok());
        let f = kdbx4_with(&[(b"M", 5, (1u64 << 40).to_le_bytes().to_vec())]);
        for cut in 0..f.len() {
            let _ = check_kdf_cost(&f[..cut]);
        }
    }
}
