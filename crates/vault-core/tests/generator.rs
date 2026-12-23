use std::collections::HashSet;

use vault_core::{ExposeSecret, PasswordSpec, VaultError, generate_password};

fn gen_str(spec: &PasswordSpec) -> String {
    generate_password(spec).unwrap().expose_secret().to_owned()
}

#[test]
fn default_has_length_and_every_class() {
    let spec = PasswordSpec::default();
    for _ in 0..200 {
        let p = gen_str(&spec);
        assert_eq!(p.len(), 20);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()), "{p}");
        assert!(p.chars().any(|c| c.is_ascii_uppercase()), "{p}");
        assert!(p.chars().any(|c| c.is_ascii_digit()), "{p}");
        assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()), "{p}");
    }
}

#[test]
fn respects_disabled_classes() {
    let spec = PasswordSpec { symbols: false, uppercase: false, ..Default::default() };
    for _ in 0..200 {
        let p = gen_str(&spec);
        assert!(p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()), "{p}");
    }
}

#[test]
fn excludes_ambiguous_characters() {
    let spec = PasswordSpec { length: 256, exclude_ambiguous: true, ..Default::default() };
    for _ in 0..50 {
        let p = gen_str(&spec);
        assert!(!p.chars().any(|c| "Il1O0o|`'\"".contains(c)), "{p}");
    }
}

#[test]
fn outputs_do_not_repeat() {
    let spec = PasswordSpec::default();
    let set: HashSet<String> = (0..1000).map(|_| gen_str(&spec)).collect();
    assert_eq!(set.len(), 1000);
}

#[test]
fn distribution_is_roughly_uniform() {
    // Digits only: 10 symbols, 100k draws -> ~10k each. Allow +/-5%.
    let spec = PasswordSpec {
        length: 100,
        lowercase: false,
        uppercase: false,
        digits: true,
        symbols: false,
        exclude_ambiguous: false,
    };
    let mut counts = [0usize; 10];
    for _ in 0..1000 {
        for c in gen_str(&spec).bytes() {
            counts[(c - b'0') as usize] += 1;
        }
    }
    for (d, n) in counts.iter().enumerate() {
        assert!((9_500..=10_500).contains(n), "digit {d} appeared {n} times");
    }
}

#[test]
fn invalid_specs_error() {
    let too_short = PasswordSpec { length: 7, ..Default::default() };
    let too_long = PasswordSpec { length: 257, ..Default::default() };
    let nothing = PasswordSpec {
        lowercase: false,
        uppercase: false,
        digits: false,
        symbols: false,
        ..Default::default()
    };
    for spec in [too_short, too_long, nothing] {
        assert!(matches!(generate_password(&spec), Err(VaultError::InvalidGeneratorSpec(_))));
    }
}

#[test]
fn entropy_estimate() {
    let spec = PasswordSpec::default(); // 26+26+10+27 = 89 chars, 20 long
    let bits = spec.entropy_bits();
    assert!((129.0..=130.0).contains(&bits), "{bits}");
}
