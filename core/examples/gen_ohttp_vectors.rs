//! Oblivious HTTP mailbox cases (docs/CONNECT.md §3.1) for diff/ohttp_ref.py:
//! `cargo run --example gen_ohttp_vectors -- N`. Each case is a request the
//! Rust client encapsulated for a gateway seed, and the answer the Rust
//! gateway sealed with a given response nonce.
use serde_json::{Value, json};
use zeconnect::crypto::{Entropy, FRAME_LEN, sha256};
use zeconnect::ohttp::{Gateway, Op, encapsulate, keys_hash};

struct Fixed(Vec<u8>);
impl Entropy for Fixed {
    fn fill(&mut self, buf: &mut [u8]) {
        buf.copy_from_slice(&self.0[..buf.len()]);
    }
}

fn h(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn case(i: u32) -> Value {
    let seed = sha256(&[b"zeconnect ohttp vectors", &i.to_be_bytes()]);
    let key_id = seed[0];
    let g = Gateway::from_seed(key_id, &seed).unwrap();
    let op = [Op::Put, Op::Get, Op::Delete][i as usize % 3];
    let id: [u8; 16] = sha256(&[&seed, b"id"])[..16].try_into().unwrap();
    let frame: Vec<u8> = if op == Op::Put {
        (0..FRAME_LEN / 32).flat_map(|k| sha256(&[&seed, b"frame", &(k as u32).to_be_bytes()])).collect()
    } else {
        Vec::new()
    };
    let (req, _) = encapsulate(g.keys(), &keys_hash(g.keys()), op, &id, &frame).unwrap();
    let (got, sealer) = g.open(&req).unwrap();
    let got = got.unwrap();
    assert_eq!((got.op, got.id, &got.frame), (op, id, &frame));
    let (status, body): (u16, Vec<u8>) = match (op, i % 2) {
        (Op::Put, 0) => (201, vec![]),
        (Op::Put, _) => (409, vec![]),
        (Op::Get, 0) => (200, sha256(&[&seed, b"answer"]).repeat(FRAME_LEN / 32)),
        (Op::Get, _) => (404, vec![]),
        (Op::Delete, _) => (204, vec![]),
    };
    let nonce = sha256(&[&seed, b"response nonce"]).to_vec();
    let resp = sealer.seal_mailbox(status, &body, &mut Fixed(nonce.clone())).unwrap();
    json!({
        "seed": h(&seed), "key_id": key_id, "keys": h(g.keys()), "keys_hash": h(&keys_hash(g.keys())),
        "op": format!("{op:?}").to_uppercase(), "id": h(&id), "frame": h(&frame),
        "enc_request": h(&req),
        "status": status, "body": h(&body), "response_nonce": h(&nonce), "enc_response": h(&resp),
    })
}

fn main() {
    let n: u32 = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(12);
    let cases: Vec<Value> = (0..n).map(case).collect();
    println!("{}", serde_json::to_string_pretty(&json!({ "cases": cases })).unwrap());
}
