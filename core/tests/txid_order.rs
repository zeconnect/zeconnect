//! §6.3 txid byte order: every txid field carries the bytes in the order a
//! block explorer displays them, the reverse of the digest order.
//! tests/vectors/txid-order.json holds a v4 testnet transaction (its txid is
//! the double SHA-256 of its bytes) and the txid zcash_protocol's `TxId`
//! displays for it.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::crypto::sha256;
use zeconnect::messages::{PaymentResult, ResultStatus, TxState, TxStatus, TxStatusAnswer};
use zcash_protocol::TxId;

fn vector() -> serde_json::Value {
    serde_json::from_str(include_str!("vectors/txid-order.json")).unwrap()
}

#[test]
fn explorer_order_is_the_reverse_of_the_digest() {
    let v = vector();
    let tx = hex::decode(v["tx"].as_str().unwrap()).unwrap();
    let digest = sha256(&[&sha256(&[&tx])]);
    assert_eq!(hex::encode(digest), v["digest_order_hex"].as_str().unwrap());
    // librustzcash keeps the digest order inside TxId and displays it reversed
    assert_eq!(TxId::from_bytes(digest).to_string(), v["explorer_hex"].as_str().unwrap());
    let mut reversed = digest;
    reversed.reverse();
    assert_eq!(hex::encode(reversed), v["explorer_hex"].as_str().unwrap());
    assert_ne!(reversed, digest, "the vector must tell the two orders apart");
}

#[test]
fn wire_txid_fields_carry_explorer_order() {
    let v = vector();
    let explorer: [u8; 32] = hex::decode(v["explorer_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
    let r = PaymentResult { request_id: [1; 16], status: ResultStatus::Broadcast, txid: explorer, reason: String::new() };
    let body = r.encode().unwrap();
    assert_eq!(hex::encode(&body[17..49]), v["explorer_hex"].as_str().unwrap());
    let a = TxStatusAnswer {
        query_id: [2; 16],
        entries: vec![TxStatus { txid: explorer, state: TxState::Mined, height: 280_003, received_zat: 0 }],
    };
    let body = a.encode().unwrap();
    assert_eq!(hex::encode(&body[18..50]), v["explorer_hex"].as_str().unwrap());
}
