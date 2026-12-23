//! Show how long unlocking takes on this machine.
//! Run: cargo run --release --example calibrate -p vault-core
use std::time::{Duration, Instant};

use vault_core::{KdfParams, SecretString, Vault};

fn main() -> vault_core::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("timing.kdbx");
    let password = SecretString::from("timing-only".to_owned());

    let defaults = KdfParams::default();
    Vault::create(&path, &password, defaults)?;
    let start = Instant::now();
    Vault::open(&path, &password)?;
    println!("defaults {defaults:?}: unlock took {:?}", start.elapsed());

    for (memory, target_ms) in [(64, 500), (128, 1000)] {
        let p = KdfParams::calibrate(Duration::from_millis(target_ms), memory, 2)?;
        println!("calibrated for {target_ms} ms at {memory} MiB: {p:?}");
    }
    Ok(())
}
