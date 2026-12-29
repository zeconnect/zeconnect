//! tests/vectors/ua-revisions.json (examples/ua_vectors.rs) against the
//! core: each address gets the outcome recorded for it as a payee (§6.2
//! rules 1, 2, 7) and as a session address (ACCESS §4), and a request
//! carries it in the encoding recorded.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::Error;
use zeconnect::access::{AddressAnswer, check_session_address};
use zeconnect::messages::{MAX_MONEY_ZAT, Network};
use zeconnect::payment::{PaymentSpec, build_request, check_payee, check_request};

fn network(a: &serde_json::Value) -> Network {
    match a["network"].as_u64().unwrap() {
        0 => Network::Main,
        1 => Network::Test,
        2 => Network::Regtest,
        x => panic!("network {x}"),
    }
}

#[test]
fn recorded_outcomes_hold() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/ua-revisions.json")).unwrap();
    let list = v["addresses"].as_array().unwrap();
    assert_eq!(list.len(), 174);
    for a in list {
        let addr = a["address"].as_str().unwrap();
        let n = network(a);
        let got = match (check_payee(addr, n, true, true), check_payee(addr, n, false, true)) {
            (Ok((_, false)), Err(Error::OrchardNeedsNu63)) => "orchard",
            (Ok((_, true)), Ok((_, true))) => "transparent",
            (Err(Error::NotShielded), _) => "NotShielded",
            (Err(Error::WrongNetwork), _) => "WrongNetwork",
            other => panic!("{addr}: {other:?}"),
        };
        assert_eq!(got, a["outcome"].as_str().unwrap(), "{}: {addr}", a["name"]);
        let Some(sent) = a["sent"].as_str() else {
            assert!(got != "orchard" && got != "transparent", "{}", a["name"]);
            continue;
        };
        assert_eq!(check_payee(addr, n, true, true).unwrap().0.encode(), sent, "{}", a["name"]);
        let shielded_only = check_payee(addr, n, true, false).map(|(a, t)| (a.encode(), t));
        assert_eq!(shielded_only, if got == "orchard" { Ok((sent.into(), false)) } else { Err(Error::NotShielded) }, "{}", a["name"]);
        let spec = PaymentSpec { address: addr.into(), amount_zat: 1000, label: None, transparent: true };
        for uri in [build_request(&[spec], n, MAX_MONEY_ZAT, false, true, 0).unwrap(), format!("zcash:{addr}?amount=1")] {
            let p = check_request(&uri, n, MAX_MONEY_ZAT, false, true, 0).unwrap().remove(0);
            assert_eq!((p.address.as_str(), p.transparent), (sent, got == "transparent"), "{}: {uri}", a["name"]);
        }
    }
}

/// ACCESS §4 on both sides of the wire: the wallet's encoder and the app's
/// decoder refuse what the vectors refuse.
#[test]
fn recorded_session_outcomes_hold() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/ua-revisions.json")).unwrap();
    let lists = [&v["addresses"], &v["session_addresses"]];
    let mut seen = std::collections::BTreeMap::new();
    for a in lists.iter().flat_map(|l| l.as_array().unwrap()) {
        let (addr, n) = (a["address"].as_str().unwrap(), network(a));
        let want = match a["session"].as_str().unwrap() {
            "ok" => Ok(()),
            "NotShielded" => Err(Error::NotShielded),
            "WrongNetwork" => Err(Error::WrongNetwork),
            x => panic!("outcome {x}"),
        };
        assert_eq!(check_session_address(addr, n), want, "{}: {addr:?}", a["name"]);
        let mut body = vec![7; 16];
        body.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        body.extend_from_slice(addr.as_bytes());
        assert_eq!(AddressAnswer::decode(&body, n).map(|_| ()), want, "{}: {addr:?}", a["name"]);
        let answer = AddressAnswer { query_id: [7; 16], address: addr.into() };
        assert_eq!(answer.encode(n).map(|b| assert_eq!(b, body)), want, "{}: {addr:?}", a["name"]);
        *seen.entry(a["session"].as_str().unwrap()).or_insert(0) += 1;
    }
    assert_eq!(seen.len(), 3, "{seen:?}");
}
