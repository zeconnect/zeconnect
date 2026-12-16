//! Wycheproof X25519 vectors (source named in
//! tests/vectors/wycheproof-x25519.json), run against the X25519 inside
//! X-Wing. An all-zero shared secret (a low-order public key) is refused by
//! libcrux; every other vector, valid or acceptable, gives the stated secret.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

fn h(v: &serde_json::Value, k: &str) -> [u8; 32] {
    hex::decode(v[k].as_str().unwrap()).unwrap().try_into().unwrap()
}

#[test]
fn x25519_vectors() {
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/wycheproof-x25519.json")).unwrap();
    let tests = all["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 518);
    let (mut zero, mut matched) = (0, 0);
    for v in tests {
        let result = v["result"].as_str().unwrap();
        assert!(result == "valid" || result == "acceptable", "tcId {}: {result}", v["tcId"]);
        let expected = h(v, "shared");
        let mut out = [0u8; 32];
        let r = libcrux_curve25519::ecdh(&mut out, &h(v, "public"), &h(v, "private"));
        if expected == [0u8; 32] {
            assert!(r.is_err(), "tcId {}: all-zero secret accepted", v["tcId"]);
            zero += 1;
        } else {
            assert!(r.is_ok(), "tcId {} {:?} refused", v["tcId"], v["flags"]);
            assert_eq!(out, expected, "tcId {} {:?}", v["tcId"], v["flags"]);
            matched += 1;
        }
    }
    assert!(zero > 0 && matched > 0);
}
