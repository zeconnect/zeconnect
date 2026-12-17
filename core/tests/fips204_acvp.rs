//! FIPS 204 ML-DSA vectors from NIST's ACVP server (the source of each group
//! and the selection are named in tests/vectors/acvp-mldsa.json), run against
//! libcrux-ml-dsa through the parameter sets the sign-in module registers
//! (ACCESS §5.1): key generation from the seed ξ, and the external pure
//! interface with a context string for signing and verification.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use libcrux_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87, MLDSASignature, MLDSASigningKey, MLDSAVerificationKey};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/acvp-mldsa.json")).unwrap()
}
fn group(name: &str) -> Vec<serde_json::Value> {
    let g = vectors()[name].as_array().unwrap().clone();
    assert!(!g.is_empty(), "{name} is empty");
    g
}
fn bytes(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}
fn fixed<const N: usize>(v: &serde_json::Value, k: &str) -> [u8; N] {
    bytes(v, k).try_into().unwrap_or_else(|b: Vec<u8>| panic!("{k}: {} bytes, not {N}", b.len()))
}

/// (public key, signing key) from ML-DSA.KeyGen_internal(ξ).
fn key_gen(set: &str, seed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    match set {
        "ML-DSA-44" => {
            let kp = ml_dsa_44::generate_key_pair(seed);
            (kp.verification_key.as_slice().to_vec(), kp.signing_key.as_slice().to_vec())
        }
        "ML-DSA-65" => {
            let kp = ml_dsa_65::generate_key_pair(seed);
            (kp.verification_key.as_slice().to_vec(), kp.signing_key.as_slice().to_vec())
        }
        "ML-DSA-87" => {
            let kp = ml_dsa_87::generate_key_pair(seed);
            (kp.verification_key.as_slice().to_vec(), kp.signing_key.as_slice().to_vec())
        }
        _ => panic!("parameter set {set}"),
    }
}

fn sign(set: &str, sk: &[u8], msg: &[u8], ctx: &[u8], rnd: [u8; 32]) -> Vec<u8> {
    fn key<const N: usize>(sk: &[u8]) -> MLDSASigningKey<N> {
        MLDSASigningKey::new(sk.try_into().unwrap())
    }
    match set {
        "ML-DSA-44" => ml_dsa_44::sign(&key(sk), msg, ctx, rnd).unwrap().as_slice().to_vec(),
        "ML-DSA-65" => ml_dsa_65::sign(&key(sk), msg, ctx, rnd).unwrap().as_slice().to_vec(),
        "ML-DSA-87" => ml_dsa_87::sign(&key(sk), msg, ctx, rnd).unwrap().as_slice().to_vec(),
        _ => panic!("parameter set {set}"),
    }
}

/// None when the key or signature has the wrong length for the set.
fn verify(set: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Option<bool> {
    fn run<const P: usize, const S: usize>(
        pk: &[u8],
        sig: &[u8],
        f: impl FnOnce(&MLDSAVerificationKey<P>, &MLDSASignature<S>) -> bool,
    ) -> Option<bool> {
        let pk = MLDSAVerificationKey::new(pk.try_into().ok()?);
        let sig = MLDSASignature::new(sig.try_into().ok()?);
        Some(f(&pk, &sig))
    }
    match set {
        "ML-DSA-44" => run(pk, sig, |k, s| ml_dsa_44::verify(k, msg, ctx, s).is_ok()),
        "ML-DSA-65" => run(pk, sig, |k, s| ml_dsa_65::verify(k, msg, ctx, s).is_ok()),
        "ML-DSA-87" => run(pk, sig, |k, s| ml_dsa_87::verify(k, msg, ctx, s).is_ok()),
        _ => panic!("parameter set {set}"),
    }
}

/// ML-DSA.KeyGen_internal(ξ) (FIPS 204 Algorithm 6): libcrux takes ξ.
#[test]
fn key_generation() {
    let mut sets = std::collections::BTreeSet::new();
    for v in group("keyGen") {
        let set = v["parameterSet"].as_str().unwrap();
        let (pk, sk) = key_gen(set, fixed(&v, "seed"));
        assert_eq!(pk, bytes(&v, "pk"), "{set} tcId {}: pk", v["tcId"]);
        assert_eq!(sk, bytes(&v, "sk"), "{set} tcId {}: sk", v["tcId"]);
        sets.insert(set.to_string());
    }
    assert_eq!(sets.len(), 3);
}

/// ML-DSA.Sign (FIPS 204 Algorithm 2) with a context string; `rnd` is all
/// zero for the deterministic variant.
#[test]
fn signing() {
    let (mut det, mut hedged) = (0, 0);
    for v in group("sigGen") {
        let set = v["parameterSet"].as_str().unwrap();
        let sig = sign(set, &bytes(&v, "sk"), &bytes(&v, "message"), &bytes(&v, "context"), fixed(&v, "rnd"));
        assert_eq!(sig, bytes(&v, "signature"), "{set} tcId {}", v["tcId"]);
        if v["deterministic"].as_bool().unwrap() { det += 1 } else { hedged += 1 }
    }
    assert!(det > 0 && hedged > 0, "deterministic {det}, hedged {hedged}");
}

/// ML-DSA.Verify (FIPS 204 Algorithm 3) with a context string: every
/// passing vector verifies and every failing one is refused.
#[test]
fn verification() {
    let (mut pass, mut fail) = (0, 0);
    for v in group("sigVer") {
        let set = v["parameterSet"].as_str().unwrap();
        let want = v["testPassed"].as_bool().unwrap();
        let got = verify(set, &bytes(&v, "pk"), &bytes(&v, "message"), &bytes(&v, "context"), &bytes(&v, "signature"))
            .unwrap_or(false);
        assert_eq!(got, want, "{set} tcId {} ({})", v["tcId"], v["reason"]);
        if want { pass += 1 } else { fail += 1 }
    }
    assert!(pass > 0 && fail > 0, "pass {pass}, fail {fail}");
}
