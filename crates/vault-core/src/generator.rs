//! Password generator backed by the operating system's CSPRNG.

use secrecy::SecretString;
use zeroize::Zeroize;

use crate::error::{Result, VaultError};

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>/?~";
/// Characters that are easy to misread (l/1/I, O/0, quotes, pipes).
const AMBIGUOUS: &[u8] = b"Il1O0o|`'\"";

/// What the generated password should contain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordSpec {
    /// Total length (8-256).
    pub length: usize,
    /// Include a-z.
    pub lowercase: bool,
    /// Include A-Z.
    pub uppercase: bool,
    /// Include 0-9.
    pub digits: bool,
    /// Include symbols.
    pub symbols: bool,
    /// Leave out look-alike characters such as `l`, `1`, `O`, `0`.
    pub exclude_ambiguous: bool,
}

impl Default for PasswordSpec {
    fn default() -> Self {
        PasswordSpec {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

impl PasswordSpec {
    fn classes(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (on, set) in [
            (self.lowercase, LOWER),
            (self.uppercase, UPPER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ] {
            if on {
                let chars: Vec<u8> = set
                    .iter()
                    .copied()
                    .filter(|c| !(self.exclude_ambiguous && AMBIGUOUS.contains(c)))
                    .collect();
                out.push(chars);
            }
        }
        out
    }

    /// Approximate strength in bits: `length * log2(alphabet size)`.
    pub fn entropy_bits(&self) -> f64 {
        let pool: usize = self.classes().iter().map(Vec::len).sum();
        if pool == 0 {
            return 0.0;
        }
        self.length as f64 * (pool as f64).log2()
    }
}

/// Generate a password. Each enabled character class appears at least once.
pub fn generate_password(spec: &PasswordSpec) -> Result<SecretString> {
    if !(8..=256).contains(&spec.length) {
        return Err(VaultError::InvalidGeneratorSpec("length must be 8-256"));
    }
    let classes = spec.classes();
    if classes.is_empty() {
        return Err(VaultError::InvalidGeneratorSpec("enable at least one character type"));
    }
    let pool: Vec<u8> = classes.iter().flatten().copied().collect();

    let mut chars: Vec<u8> = Vec::with_capacity(spec.length);
    for class in &classes {
        chars.push(class[uniform(class.len())?]);
    }
    while chars.len() < spec.length {
        chars.push(pool[uniform(pool.len())?]);
    }
    // Fisher-Yates, so the guaranteed characters are not always at the front.
    for i in (1..chars.len()).rev() {
        let j = uniform(i + 1)?;
        chars.swap(i, j);
    }

    // `chars` was allocated at full capacity, so it never reallocated and left
    // no stray copies. Move the buffer into the String (no copy) and wipe on error.
    match String::from_utf8(std::mem::take(&mut chars)) {
        Ok(password) => Ok(SecretString::from(password)),
        Err(e) => {
            e.into_bytes().zeroize();
            unreachable!("generator produces ASCII only")
        }
    }
}

/// Unbiased random index in `0..n` (rejection sampling over u32).
fn uniform(n: usize) -> Result<usize> {
    debug_assert!(n > 0 && n <= u32::MAX as usize);
    let n = n as u32;
    let limit = u32::MAX - (u32::MAX % n);
    loop {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf)?;
        let v = u32::from_le_bytes(buf);
        if v < limit {
            return Ok((v % n) as usize);
        }
    }
}
