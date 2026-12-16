//! X-Wing draft-06 Appendix C vectors, run through the crate's own wrappers.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::crypto::{Entropy, KemSecret, kem_decaps, kem_encaps, kem_public};

struct Fixed(Vec<u8>);
impl Entropy for Fixed {
    fn fill(&mut self, buf: &mut [u8]) {
        assert_eq!(buf.len(), self.0.len(), "unexpected entropy request size");
        buf.copy_from_slice(&self.0);
    }
}

fn vectors() -> Vec<serde_json::Value> {
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/xwing-draft06.json")).unwrap();
    assert!(all["source"].as_str().unwrap().starts_with("draft-connolly-cfrg-xwing-kem-06"));
    all["tests"].as_array().unwrap().clone()
}
fn h(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn draft06_vectors() {
    let vs = vectors();
    assert_eq!(vs.len(), 3);
    for v in &vs {
        let seed: [u8; 32] = h(v, "seed").try_into().unwrap();
        assert_eq!(kem_public(&seed).to_vec(), h(v, "pk"));
        let (ss, ct) = kem_encaps(&h(v, "pk"), &mut Fixed(h(v, "eseed"))).unwrap();
        assert_eq!(ct.to_vec(), h(v, "ct"));
        assert_eq!(ss.to_vec(), h(v, "ss"));
        assert_eq!(kem_decaps(&KemSecret::from_seed(seed), &ct).unwrap().to_vec(), h(v, "ss"));
    }
}

#[test]
fn wrong_seed_does_not_decapsulate_to_the_vector() {
    let v = &vectors()[0];
    let mut seed: [u8; 32] = h(v, "seed").try_into().unwrap();
    seed[0] ^= 1;
    let ss = kem_decaps(&KemSecret::from_seed(seed), &h(v, "ct")).unwrap();
    assert_ne!(ss.to_vec(), h(v, "ss"));
}

#[test]
fn malformed_public_keys_refused() {
    let v = &vectors()[0];
    let pk = h(v, "pk");
    let mut e = Fixed(vec![0; 64]);
    assert!(kem_encaps(&pk[..1215], &mut e).is_err());
    let mut long = pk.clone();
    long.push(0);
    assert!(kem_encaps(&long, &mut e).is_err());
    // ML-KEM coefficient >= q (3329): first 12-bit coefficient set to 0xFFF.
    let mut bad = pk.clone();
    bad[0] = 0xFF;
    bad[1] |= 0x0F;
    assert!(kem_encaps(&bad, &mut e).is_err());
    assert!(kem_encaps(&pk, &mut e).is_ok());
}
