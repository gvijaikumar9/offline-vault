use std::time::{Duration, Instant};

use keepass::{
    Database, DatabaseKey,
    config::{DatabaseConfig, KdfConfig},
};

use crate::error::{Result, VaultError};

/// Argon2id key-derivation settings for a vault.
///
/// Higher values make every guess at the master password slower and more
/// memory-hungry for an attacker, and also make unlock/save slower for you.
/// Use [`KdfParams::calibrate`] to pick `iterations` for a target unlock time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory per derivation, in MiB.
    pub memory_mib: u32,
    /// Number of passes over memory.
    pub iterations: u32,
    /// Number of lanes.
    pub parallelism: u32,
}

impl KdfParams {
    /// Lower bound on memory (MiB).
    pub const MIN_MEMORY_MIB: u32 = 16;
    /// Upper bound on memory (MiB).
    pub const MAX_MEMORY_MIB: u32 = 4096;
    /// Upper bound on iterations.
    pub const MAX_ITERATIONS: u32 = 1000;
    /// Upper bound on parallelism.
    pub const MAX_PARALLELISM: u32 = 16;

    /// Check the parameters are in the allowed range.
    pub fn validate(&self) -> Result<()> {
        if !(Self::MIN_MEMORY_MIB..=Self::MAX_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(VaultError::InvalidKdfParams("memory must be 16-4096 MiB"));
        }
        if !(1..=Self::MAX_ITERATIONS).contains(&self.iterations) {
            return Err(VaultError::InvalidKdfParams("iterations must be 1-1000"));
        }
        if !(1..=Self::MAX_PARALLELISM).contains(&self.parallelism) {
            return Err(VaultError::InvalidKdfParams("parallelism must be 1-16"));
        }
        // Never create a vault that our own open-time cost check would refuse.
        if u64::from(self.memory_mib) * u64::from(self.iterations) > crate::header::MAX_ARGON2_WORK {
            return Err(VaultError::InvalidKdfParams("memory x iterations is too large to unlock in reasonable time"));
        }
        Ok(())
    }

    /// Find the iteration count that makes one key derivation take at least
    /// `target` on this machine, with the given memory and parallelism.
    ///
    /// Typical targets: 500 ms to 1 s. This runs real derivations, so it takes
    /// roughly 2-3x `target` to finish.
    pub fn calibrate(target: Duration, memory_mib: u32, parallelism: u32) -> Result<KdfParams> {
        let mut params = KdfParams { memory_mib, iterations: 1, parallelism };
        params.validate()?;
        let work_cap = u32::try_from(crate::header::MAX_ARGON2_WORK / u64::from(memory_mib.max(1)))
            .unwrap_or(u32::MAX);
        let max_iterations = Self::MAX_ITERATIONS.min(work_cap).max(1);

        for _ in 0..8 {
            let elapsed = time_one_derivation(params)?;
            if elapsed >= target || params.iterations >= max_iterations {
                return Ok(params);
            }
            // Time scales ~linearly with iterations; estimate, then re-measure.
            let ratio = target.as_secs_f64() / elapsed.as_secs_f64().max(1e-6);
            let estimate = (f64::from(params.iterations) * ratio).ceil() as u32;
            params.iterations = estimate.clamp(params.iterations + 1, max_iterations);
        }
        Ok(params)
    }

    pub(crate) fn to_kdbx(self) -> KdfConfig {
        KdfConfig::Argon2id {
            iterations: u64::from(self.iterations),
            memory: u64::from(self.memory_mib) * 1024 * 1024,
            parallelism: self.parallelism,
            version: argon2::Version::Version13,
        }
    }

    /// Read Argon2id parameters back from a KDBX config. Returns `None` for
    /// other KDFs (AES-KDF or Argon2d, used by some older KeePass vaults).
    pub(crate) fn from_kdbx(config: &KdfConfig) -> Option<KdfParams> {
        match config {
            KdfConfig::Argon2id { iterations, memory, parallelism, .. } => Some(KdfParams {
                memory_mib: u32::try_from(memory / (1024 * 1024)).ok()?,
                iterations: u32::try_from(*iterations).ok()?,
                parallelism: *parallelism,
            }),
            _ => None,
        }
    }
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 2 lanes: above the OWASP Argon2id minimums.
    /// Call [`KdfParams::calibrate`] at vault creation to tune for the machine.
    fn default() -> Self {
        KdfParams { memory_mib: 64, iterations: 3, parallelism: 2 }
    }
}

/// Time one full KDBX key derivation by encrypting an empty database in memory.
fn time_one_derivation(params: KdfParams) -> Result<Duration> {
    let mut config = DatabaseConfig::default();
    config.kdf_config = params.to_kdbx();
    let db = Database::with_config(config);
    let key = DatabaseKey::new().with_password("calibration");

    let mut sink = Vec::new();
    let start = Instant::now();
    db.save(&mut sink, key).map_err(|e| VaultError::Save(e.to_string()))?;
    Ok(start.elapsed())
}
