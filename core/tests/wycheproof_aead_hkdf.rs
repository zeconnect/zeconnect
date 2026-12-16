//! Wycheproof ChaCha20-Poly1305 and HKDF-SHA-256 vectors (sources named in
//! the vector files), run against the libcrux calls `crypto` makes and,
//! where a vector fits the session's parameters, against `crypto` itself:
//! a nonce of four zero bytes and a counter (`crypto::seal`, `open`), and a
//! 32-byte output (`crypto::hkdf`).

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::crypto;

fn b(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn chacha20poly1305_vectors() {
    let all: serde_json::Value =
        serde_json::from_str(include_str!("vectors/wycheproof-chacha20poly1305.json")).unwrap();
    let (mut valid, mut invalid, mut through_crypto) = (0, 0, 0);
    for t in all["tests"].as_array().unwrap() {
        let id = &t["tcId"];
        let key: [u8; 32] = b(t, "key").try_into().unwrap();
        let iv: [u8; 12] = b(t, "iv").try_into().unwrap();
        let (aad, msg) = (b(t, "aad"), b(t, "msg"));
        let sealed = [b(t, "ct"), b(t, "tag")].concat();
        let mut pt = vec![0u8; sealed.len() - 16];
        let opened = libcrux_chacha20poly1305::decrypt(&key, &mut pt, &sealed, &aad, &iv);
        let counter = (iv[..4] == [0; 4]).then(|| u64::from_be_bytes(iv[4..].try_into().unwrap()));
        match t["result"].as_str().unwrap() {
            "valid" => {
                let mut ct = vec![0u8; msg.len() + 16];
                libcrux_chacha20poly1305::encrypt(&key, &msg, &mut ct, &aad, &iv).unwrap();
                assert_eq!(ct, sealed, "tcId {id}: seal");
                assert!(opened.is_ok(), "tcId {id}: open");
                assert_eq!(pt, msg, "tcId {id}: opened plaintext");
                if let Some(n) = counter {
                    assert_eq!(crypto::seal(&key, n, &aad, &msg), sealed, "tcId {id}: crypto::seal");
                    assert_eq!(crypto::open(&key, n, &aad, &sealed).unwrap(), msg, "tcId {id}: crypto::open");
                    through_crypto += 1;
                }
                valid += 1;
            }
            _ => {
                assert!(opened.is_err(), "tcId {id}: an invalid vector opened");
                if let Some(n) = counter {
                    assert!(crypto::open(&key, n, &aad, &sealed).is_err(), "tcId {id}: crypto::open");
                }
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid, through_crypto), (256, 60, 10));
}

#[test]
fn hkdf_sha256_vectors() {
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/wycheproof-hkdf-sha256.json")).unwrap();
    let (mut valid, mut invalid, mut through_crypto) = (0, 0, 0);
    for t in all["tests"].as_array().unwrap() {
        let id = &t["tcId"];
        let (ikm, salt, info) = (b(t, "ikm"), b(t, "salt"), b(t, "info"));
        let size = t["size"].as_u64().unwrap() as usize;
        let mut out = vec![0u8; size];
        let r = libcrux_hkdf::hkdf(libcrux_hkdf::Algorithm::Sha256, &mut out, &salt, &ikm, &info);
        match t["result"].as_str().unwrap() {
            "valid" => {
                assert!(r.is_ok(), "tcId {id}");
                assert_eq!(out, b(t, "okm"), "tcId {id}");
                if size == 32 {
                    assert_eq!(crypto::hkdf::<32>(&salt, &ikm, &info).to_vec(), out, "tcId {id}: crypto::hkdf");
                    through_crypto += 1;
                }
                valid += 1;
            }
            _ => {
                assert!(r.is_err(), "tcId {id}: size {size} accepted");
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid, through_crypto), (83, 3, 12));
}
