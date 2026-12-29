//! Reads JSON lines {type, body, network, caps, max_payments, max_zat, swap}
//! on stdin and writes, for each, `ok` and the fields `Session::receive`
//! reads from the body, or its error, for the request body differential lane
//! (diff/request_fuzz.py). A 0x10, 0x16 or 0x18 body reaches a wallet that
//! never saw its request; a 0x13, 0x17 or 0x19 body an app that waits for
//! it, `swap` saying whether the request a 0x13 answers about was a swap.
//!
//! cargo run --example check_requests --features fuzzing < cases.jsonl

use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::BufRead;
use zeconnect::crypto::{Entropy, sha256};
use zeconnect::handshake::{AppPairing, WalletPairing};
use zeconnect::messages::{AppHello, Network, SwapPaymentRequest, WalletHello};
use zeconnect::payment::PaymentSpec;
use zeconnect::session::{
    Event, Session, T_PAIRING_CONFIRMED, T_PAYMENT_REQUEST, T_REQUEST_STATUS_ANSWER, T_REQUEST_WITHDRAW, T_SWAP_PAYMENT_REQUEST,
    T_SWAP_PAYMENT_RESULT,
};
use zeconnect::{Error, Outgoing};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

/// SHA-256(counter) stream.
struct Count(u64);
impl Entropy for Count {
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            chunk.copy_from_slice(&sha256(&[&self.0.to_be_bytes()])[..chunk.len()]);
            self.0 += 1;
        }
    }
}

/// Draws the id a request or a query is wanted to have.
struct Id([u8; 16]);
impl Entropy for Id {
    fn fill(&mut self, buf: &mut [u8]) {
        buf.copy_from_slice(&self.0);
    }
}

/// `body`'s 16 bytes from `at`, zeros past its end.
fn id_at(body: &[u8], at: usize) -> Id {
    let mut id = [0u8; 16];
    for (to, from) in id.iter_mut().zip(body.iter().skip(at)) {
        *to = *from;
    }
    Id(id)
}

/// The app's and the wallet's side of a pairing, saved.
fn pair(network: Network, caps: u32, max_payments: u16, max_zat: u64) -> Result<[Vec<u8>; 2], Error> {
    let mut rng = Count(0);
    let route = zeconnect::offer::Route {
        relay: "https://relay.example".into(),
        ohttp_relay: "https://ohttp.example".into(),
        keys_hash: [9; 32],
    };
    let now = 1_800_000_000;
    let hello = WalletHello { wallet_name: "Example Wallet".into(), network, caps, max_payments };
    let (mut app, m0) =
        AppPairing::new(&route, AppHello { app_name: "Example App".into(), max_zat, return_link: None }, now, 120, &mut rng)?;
    let mut wallet = WalletPairing::from_offer_text(&app.offer_text()?, now, hello)?;
    let m1 = wallet.on_msg0(&m0.frame, now, &mut rng)?;
    let (a, m2) = app.on_msg1(&m1.frame, now, &mut rng)?;
    let w = wallet.on_msg2(&m2.frame, now)?;
    Ok([a.session.to_bytes()?.to_vec(), w.session.to_bytes()?.to_vec()])
}

/// The app sends a request with the id `id`.
fn ask(a: &mut Session, mut id: Id, swap: bool) -> Result<(), Error> {
    let lifecycle = a.wallet_hello().lifecycle();
    let expires = u64::from(lifecycle);
    if swap {
        let req = SwapPaymentRequest {
            request_id: [0; 16],
            zat: 1,
            asset: "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
            recipient: "0xf842d34a6ee667a6ada37791dcc030e6c0ec2eb2".into(),
            label: String::new(),
            expires,
            owed: String::new(),
        };
        return a.request_swap_payment(&req, &mut id).map(|_| ());
    }
    let net = match a.wallet_hello().network {
        Network::Main => NetworkType::Main,
        Network::Test => NetworkType::Test,
        Network::Regtest => NetworkType::Regtest,
    };
    let address =
        unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([1; 43]))]).unwrap().encode(&net);
    a.request_payment(&[PaymentSpec { address, amount_zat: 1, label: None, transparent: true }], expires, &mut id).map(|_| ())
}

/// The fields read from an accepted body; those the wallet's capabilities
/// leave out are null.
fn fields(ev: Event, lifecycle: bool) -> Value {
    let h = |b: &[u8]| hex::encode(b);
    let last = |v: Value| if lifecycle { v } else { Value::Null };
    match ev {
        Event::PaymentRequest { request_id, payments, expires, .. } => {
            let payments: Vec<Value> = payments
                .iter()
                .map(|p| json!({"address": p.address, "zat": p.amount_zat, "label": p.label, "message": p.message, "memo": p.memo, "public": p.transparent}))
                .collect();
            json!({"request_id": h(&request_id), "payments": payments, "expires": last(expires.into())})
        }
        Event::SwapPaymentRequest(r) => json!({
            "request_id": h(&r.request_id), "zat": r.zat, "asset": r.asset, "recipient": r.recipient, "label": r.label,
            "expires": last(r.expires.into()), "owed": last(r.owed.into()),
        }),
        Event::SwapPaymentResult(r) => json!({
            "request_id": h(&r.request_id), "status": r.status as u8, "txid": h(&r.txid), "provider": r.provider,
            "deposit_address": r.deposit_address, "deposit_memo": r.deposit_memo, "reference": r.reference,
            "reason": r.reason, "quoted": last(r.quoted.into()),
        }),
        Event::RequestStatus(r) => {
            let d = r.swap.as_ref();
            let text = |t: Option<&String>| last(t.cloned().unwrap_or_default().into());
            json!({
                "query_id": h(&r.query_id), "request_id": h(&r.request_id), "state": r.state as u8, "txid": h(&r.txid),
                "height": r.height, "provider": text(d.map(|d| &d.provider)),
                "deposit_address": text(d.map(|d| &d.deposit_address)), "deposit_memo": text(d.map(|d| &d.deposit_memo)),
                "reference": text(d.map(|d| &d.reference)), "quoted": text(d.map(|d| &d.quoted)),
            })
        }
        ev => panic!("no fields for {ev:?}"),
    }
}

fn decide(case: &Value, pairs: &mut HashMap<String, [Vec<u8>; 2]>) -> Result<Value, Error> {
    let int = |k: &str| case[k].as_u64().unwrap();
    let ty = int("type") as u8;
    let body = hex::decode(case["body"].as_str().unwrap()).unwrap();
    let key = format!("{} {} {} {}", int("network"), int("caps"), int("max_payments"), int("max_zat"));
    if !pairs.contains_key(&key) {
        let network = [Network::Main, Network::Test, Network::Regtest][int("network") as usize];
        pairs.insert(key.clone(), pair(network, int("caps") as u32, int("max_payments") as u16, int("max_zat"))?);
    }
    let [a, w] = &pairs[&key];
    let (mut a, mut w) = (Session::from_bytes(a)?, Session::from_bytes(w)?);
    let lifecycle = w.wallet_hello().lifecycle();
    let mut rng = Count(1 << 32);
    let mut open = |to: &mut Session, f: Outgoing| to.receive(&f.id, &f.frame, &mut rng);
    match ty {
        T_PAYMENT_REQUEST | T_SWAP_PAYMENT_REQUEST => Ok(fields(open(&mut w, a.fuzz_seal(ty, &body)?)?, lifecycle)),
        T_REQUEST_WITHDRAW => {
            let ev = open(&mut w, a.fuzz_seal(ty, &body)?)?;
            assert_eq!(ev, Event::Ignored, "a request never received");
            // a request with the id read from the body is refused from now on
            let id = id_at(&body, 0).0;
            let late = [&id[..], &[0, 1, b'z'], &1u64.to_be_bytes()].concat();
            let refused = open(&mut w, a.fuzz_seal(T_PAYMENT_REQUEST, &late)?);
            assert_eq!(refused.err(), Some(Error::Malformed("duplicate request id")));
            Ok(json!({"request_id": hex::encode(id)}))
        }
        T_SWAP_PAYMENT_RESULT => {
            ask(&mut a, id_at(&body, 0), true)?;
            Ok(fields(open(&mut a, w.fuzz_seal(ty, &body)?)?, lifecycle))
        }
        T_REQUEST_STATUS_ANSWER => {
            let request = id_at(&body, 16);
            ask(&mut a, Id(request.0), case["swap"].as_bool().unwrap())?;
            a.query_request_status(request.0, &mut id_at(&body, 0))?;
            Ok(fields(open(&mut a, w.fuzz_seal(ty, &body)?)?, lifecycle))
        }
        T_PAIRING_CONFIRMED => {
            let ev = open(&mut a, w.fuzz_seal(ty, &body)?)?;
            assert_eq!(ev, Event::PairingConfirmed);
            Ok(json!({}))
        }
        _ => panic!("type {ty:#x}"),
    }
}

fn main() {
    let mut pairs = HashMap::new();
    for line in std::io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        match decide(&case, &mut pairs) {
            Ok(v) => println!("ok {v}"),
            Err(e) => println!("{e:?}"),
        }
    }
}
