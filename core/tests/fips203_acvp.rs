//! FIPS 203 ML-KEM-768 vectors from NIST's ACVP server (the source each group
//! came from is named in tests/vectors/acvp-mlkem768.json), run against the
//! ML-KEM inside X-Wing and through the crate's own X-Wing key check.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use libcrux_ml_kem::mlkem768::{
    self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey,
};
use zeconnect::crypto::kem_check_public;

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/acvp-mlkem768.json")).unwrap()
}
fn group(name: &str) -> Vec<serde_json::Value> {
    let g = vectors()[name].as_array().unwrap().clone();
    assert!(!g.is_empty(), "{name} is empty");
    g
}
fn h<const N: usize>(v: &serde_json::Value, k: &str) -> [u8; N] {
    hex::decode(v[k].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap_or_else(|b: Vec<u8>| panic!("{k}: {} bytes, not {N}", b.len()))
}
fn passed(v: &serde_json::Value) -> bool {
    v["testPassed"].as_bool().unwrap()
}

/// ML-KEM.KeyGen_internal(d, z) (FIPS 203 Algorithm 16); libcrux takes d || z.
#[test]
fn key_generation() {
    for v in group("keyGen") {
        let d: [u8; 32] = h(&v, "d");
        let z: [u8; 32] = h(&v, "z");
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&d);
        seed[32..].copy_from_slice(&z);
        let kp = mlkem768::generate_key_pair(seed);
        assert_eq!(kp.public_key().as_slice(), &h::<1184>(&v, "ek"), "tcId {}", v["tcId"]);
        assert_eq!(kp.private_key().as_slice(), &h::<2400>(&v, "dk"), "tcId {}", v["tcId"]);
    }
}

/// ML-KEM.Encaps_internal(ek, m) (Algorithm 17).
#[test]
fn encapsulation() {
    for v in group("encapsulation") {
        let ek = MlKem768PublicKey::from(h::<1184>(&v, "ek"));
        let (c, k) = mlkem768::encapsulate(&ek, h(&v, "m"));
        assert_eq!(c.as_slice(), &h::<1088>(&v, "c"), "tcId {}", v["tcId"]);
        assert_eq!(k, h::<32>(&v, "k"), "tcId {}", v["tcId"]);
    }
}

/// ML-KEM.Decaps_internal(dk, c) (Algorithm 18): a modified ciphertext gives
/// the implicit-rejection key, which the vector carries as `k`.
#[test]
fn decapsulation() {
    let g = group("decapsulation");
    assert!(g.iter().any(passed) && g.iter().any(|v| !passed(v)));
    for v in g {
        let dk = MlKem768PrivateKey::from(h::<2400>(&v, "dk"));
        let c = MlKem768Ciphertext::from(h::<1088>(&v, "c"));
        assert_eq!(mlkem768::decapsulate(&dk, &c), h::<32>(&v, "k"), "tcId {}", v["tcId"]);
    }
}

/// The encapsulation key check (§7.2): every coefficient below q. Run on the
/// ML-KEM part of an X-Wing public key (ML-KEM key, then the X25519 key) through
/// `kem_check_public`, and on libcrux's own validator.
#[test]
fn encapsulation_key_check() {
    let g = group("encapsulationKeyCheck");
    assert!(g.iter().any(passed) && g.iter().any(|v| !passed(v)));
    for v in g {
        let ek: [u8; 1184] = h(&v, "ek");
        assert_eq!(mlkem768::validate_public_key(&MlKem768PublicKey::from(ek)), passed(&v), "tcId {}", v["tcId"]);
        let mut xwing = ek.to_vec();
        xwing.extend_from_slice(&[9u8; 32]);
        assert_eq!(kem_check_public(&xwing).is_ok(), passed(&v), "tcId {} {}", v["tcId"], v["reason"]);
    }
}

/// The decapsulation key check (§7.3): H(ek) inside dk matches its ek.
#[test]
fn decapsulation_key_check() {
    let g = group("decapsulationKeyCheck");
    assert!(g.iter().any(passed) && g.iter().any(|v| !passed(v)));
    for v in g {
        let dk = MlKem768PrivateKey::from(h::<2400>(&v, "dk"));
        // libcrux 0.0.12 ignores the ciphertext (ind_cca.rs validate_private_key).
        let c = MlKem768Ciphertext::from([0u8; 1088]);
        assert_eq!(mlkem768::validate_private_key(&dk, &c), passed(&v), "tcId {} {}", v["tcId"], v["reason"]);
    }
}
