//! Reads JSON lines {uri, network, caps, max_payments, max_zat} on stdin and
//! writes, for each, `ok` or the error `payment::check_request` returns, for
//! the URI differential lane (diff/zip321_ref.py).
//!
//! cargo run --example check_uris < cases.jsonl

use std::io::BufRead;
use zeconnect::messages::{CAP_MULTI_RECIPIENT, CAP_NU63, Network};
use zeconnect::payment::check_request;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let v: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let network = [Network::Main, Network::Test, Network::Regtest][v["network"].as_u64().unwrap() as usize];
        let caps = v["caps"].as_u64().unwrap() as u32;
        let r = check_request(
            v["uri"].as_str().unwrap(),
            network,
            v["max_zat"].as_u64().unwrap(),
            caps & CAP_MULTI_RECIPIENT != 0,
            caps & CAP_NU63 != 0,
            v["max_payments"].as_u64().unwrap() as u16,
        );
        match r {
            Ok(_) => println!("ok"),
            Err(e) => println!("{e:?}"),
        }
    }
}
