//! tests/vectors/connect-v1.json is what `cargo run --example gen_vectors -- 16`
//! prints; this fails when the wire format changes without regenerating it.
//! Native only: it runs `cargo` as a subprocess, which a browser cannot.
#![cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]

#[test]
fn published_vectors_are_current() {
    let out = std::process::Command::new(env!("CARGO"))
        .args(["run", "-q", "--example", "gen_vectors", "--", "16"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run gen_vectors");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let fresh: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let published: serde_json::Value =
        serde_json::from_str(include_str!("vectors/connect-v1.json")).unwrap();
    assert_eq!(fresh, published, "regenerate tests/vectors/connect-v1.json");
}
