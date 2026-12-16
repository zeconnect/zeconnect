//! tests/vectors/ua-revisions.json (examples/ua_vectors.rs) against the
//! core: each address gets the outcome recorded for it (§6.2 rules 1, 2, 7).

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::Error;
use zeconnect::messages::Network;
use zeconnect::payment::check_payee;

#[test]
fn recorded_outcomes_hold() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/ua-revisions.json")).unwrap();
    let list = v["addresses"].as_array().unwrap();
    assert_eq!(list.len(), 81);
    for a in list {
        let addr = a["address"].as_str().unwrap();
        let n = match a["network"].as_u64().unwrap() {
            0 => Network::Main,
            1 => Network::Test,
            2 => Network::Regtest,
            x => panic!("network {x}"),
        };
        let got = match (check_payee(addr, n, true), check_payee(addr, n, false)) {
            (Ok(_), Err(Error::OrchardNeedsNu63)) => "orchard",
            (Ok(_), Ok(_)) => "sapling",
            (Err(Error::NotShielded), _) => "NotShielded",
            (Err(Error::WrongNetwork), _) => "WrongNetwork",
            other => panic!("{addr}: {other:?}"),
        };
        assert_eq!(got, a["outcome"].as_str().unwrap(), "{}: {addr}", a["name"]);
    }
}
