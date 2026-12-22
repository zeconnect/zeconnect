//! Writes the in-tree seed inputs, one directory per target:
//! cargo run --bin seeds -- <dir>
//! Honest encodings of what each target parses, so the fuzzer starts past
//! the outer length and framing checks.

use std::fs;
use zcash_address::ToAddress;
use std::path::Path;
use zeconnect::access::Modules;
use zeconnect::codec::{Writer, block};
use zeconnect::handshake::{MSG1_BLOCK, MSG2_BLOCK};
use zeconnect::messages::*;
use zeconnect::payment::{PaymentSpec, build_request};
use zeconnect::session::{
    Session, T_PAYMENT_REQUEST, T_PAYMENT_RESULT, T_REKEY_OFFER, T_REQUEST_STATUS_ANSWER, T_REQUEST_STATUS_QUERY, T_REVOKE,
    T_TX_STATUS_ANSWER, T_TX_STATUS_QUERY,
};
use zeconnect_fuzz::{NOW, ah, offer, pair, pair_with, wh};

fn put(dir: &Path, target: &str, name: &str, bytes: &[u8]) {
    let d = dir.join(target);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join(name), bytes).unwrap();
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}


fn main() {
    let dir = std::env::args().nth(1).expect("output dir");
    let dir = Path::new(&dir);
    // a testnet UA with Orchard and Sapling receivers (CONNECT §6.2 rule 1)
    use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
    let payee = unified::Address::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Receiver::Sapling([1; 43])), Uitem::Data(Receiver::Orchard([1; 43]))],
    )
    .unwrap()
    .encode(&zcash_protocol::consensus::NetworkType::Test);
    let payee = payee.as_str();
    let (app, m0, mut w, _, mut rw) = offer(1);
    let text = app.offer_text().unwrap();
    put(dir, "offer", "text", text.as_bytes());
    put(dir, "offer", "bytes", &zeconnect::offer::Offer::from_text(&text).unwrap().1);
    put(dir, "handshake_msg0", "honest-padding", &[2]);
    put(dir, "handshake_msg0", "raw", &cat(&[&[0], &m0.frame]));
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    let whb = block(MSG1_BLOCK, &wh().encode().unwrap()).unwrap();
    put(dir, "handshake_msg1", "block", &cat(&[&[1], &whb[..64]]));
    put(dir, "handshake_msg1", "raw", &cat(&[&[0], &m1.frame]));
    let ahb = block(MSG2_BLOCK, &ah().encode().unwrap()).unwrap();
    put(dir, "handshake_msg2", "block", &cat(&[&[1], &ahb[..64]]));

    let uri = build_request(
        &[PaymentSpec { address: payee.into(), amount_zat: 1000, label: Some("Ana".into()) }],
        Network::Test, 100_000_000, true, true, 0,
    )
    .unwrap();
    put(dir, "payment_request", "one", &cat(&[&[1 | 4 | 8, 0, 0], uri.as_bytes()]));
    // selector 0x1D: 0x1D % 9 == 2 is check_payee, (0x1D >> 4) % 3 == 1 is test, bit 8 is nu63
    put(dir, "ffi_entry", "check-payee", &cat(&[&[0x1D], payee.as_bytes()]));
    put(dir, "ffi_entry", "offer", &cat(&[&[1], text.as_bytes()]));

    let rid = [5u8; 16];
    let res = PaymentResult { request_id: rid, status: ResultStatus::Broadcast, txid: [7; 32], reason: String::new() };
    put(dir, "payment_result", "broadcast", &res.encode().unwrap());
    let swap = SwapPaymentRequest {
        request_id: rid,
        zat: 5_000_000,
        asset: "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
        recipient: "0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2".into(),
        label: "Ana".into(),
    };
    put(dir, "swap", "request", &cat(&[&[0], &100_000_000u64.to_be_bytes(), &swap.encode(100_000_000).unwrap()]));
    let swapped = SwapPaymentResult {
        request_id: rid,
        status: ResultStatus::Declined,
        txid: [0; 32],
        provider: String::new(),
        deposit_address: String::new(),
        deposit_memo: String::new(),
        reference: String::new(),
        reason: String::new(),
    };
    put(dir, "swap", "result", &cat(&[&[1], &swapped.encode().unwrap()]));
    let q = RequestStatusQuery { query_id: [1; 16], request_id: rid };
    put(dir, "request_status", "query", &q.encode());
    let a = RequestStatusAnswer { query_id: [1; 16], request_id: rid, state: RequestState::Mined, txid: [7; 32], height: 9 };
    put(dir, "request_status", "answer", &a.encode().unwrap());
    let tq = TxStatusQuery { query_id: [2; 16], txids: vec![[3; 32], [4; 32]] };
    put(dir, "tx_status", "query", &tq.encode().unwrap());
    let ta = TxStatusAnswer {
        query_id: [2; 16],
        entries: vec![TxStatus { txid: [3; 32], state: TxState::Mined, height: 5, received_zat: 10 }],
    };
    put(dir, "tx_status", "answer", &ta.encode().unwrap());
    put(dir, "hello", "wallet", &wh().encode().unwrap());
    put(dir, "hello", "app", &ah().encode().unwrap());
    put(dir, "hello", "block", &block(40, &ah().encode().unwrap()).unwrap());

    // session script: request from the app, result from the wallet, a
    // status query, a rekey delivered, a restore
    let mut req = Writer::default();
    req.bytes(&rid).str16(&uri, 1, 3800).unwrap();
    let step = |op: u8, ty: u8, body: &[u8]| {
        let mut v = vec![op, ty];
        v.extend_from_slice(&(body.len() as u16).to_be_bytes());
        v.extend_from_slice(body);
        v
    };
    let script = cat(&[
        &step(0x00, T_PAYMENT_REQUEST, &req.0),
        &step(0x80, T_PAYMENT_RESULT, &res.encode().unwrap()),
        &step(0x00, T_REQUEST_STATUS_QUERY, &q.encode()),
        &[0x04, 0, 0x02, 0, 0x03, 0x83],
    ]);
    put(dir, "session_receive", "script", &script);
    // one step per body type, each with a body its decoder accepts
    let (_, rekey_pk) = zeconnect::crypto::kem_keygen(&mut zeconnect_fuzz::Seeded([2; 32], 0));
    let bodies: [(&str, u8, u8, Vec<u8>); 8] = [
        ("request", 0x00, T_PAYMENT_REQUEST, req.0.clone()),
        ("result", 0x80, T_PAYMENT_RESULT, res.encode().unwrap()),
        ("request-query", 0x00, T_REQUEST_STATUS_QUERY, q.encode()),
        ("request-answer", 0x80, T_REQUEST_STATUS_ANSWER, a.encode().unwrap()),
        ("tx-query", 0x00, T_TX_STATUS_QUERY, tq.encode().unwrap()),
        ("tx-answer", 0x80, T_TX_STATUS_ANSWER, ta.encode().unwrap()),
        ("rekey-offer", 0x00, T_REKEY_OFFER, rekey_pk.to_vec()),
        ("revoke", 0x80, T_REVOKE, Vec::new()),
    ];
    for (name, op, ty, body) in bodies {
        put(dir, "session_receive", name, &step(op, ty, &body));
    }

    let (pa, pw) = pair(4);
    let (mut sa, mut sw) = (pa.session, pw.session);
    put(dir, "session_from_bytes", "fresh", &sa.to_bytes().unwrap());
    let mut rng = zeconnect_fuzz::Seeded([1; 32], 0);
    let offer = sa.start_rekey(NOW, &mut rng).unwrap();
    sw.receive(&offer.id, &offer.frame, &mut rng).unwrap();
    put(dir, "session_from_bytes", "accepter-prev", &sw.to_bytes().unwrap());
    put(dir, "session_from_bytes", "offerer-outstanding", &sa.to_bytes().unwrap());
    put(dir, "ffi_entry", "state", &cat(&[&[0], &sw.to_bytes().unwrap()]));
    let _ = Session::from_bytes(&sw.to_bytes().unwrap()).unwrap();

    // modules granted, a further request open on both sides, and the app's tx-status, address and history queries open
    let (pa, pw) = pair_with(6, WalletHello { caps: wh().caps | CAP_ACCESS, ..wh() });
    let (mut sa, mut sw) = (pa.session, pw.session);
    let modules = Modules::ADDRESS.union(Modules::APP_HISTORY);
    let (rid, f) = sa.request_access(modules, &mut rng).unwrap();
    sw.receive(&f.id, &f.frame, &mut rng).unwrap();
    let g = sw.grant_access(Some(rid), modules.union(Modules::SIGN_IN), modules, 0).unwrap();
    sa.receive(&g.id, &g.frame, &mut rng).unwrap();
    let (_, f) = sa.request_access(Modules::SIGN_IN, &mut rng).unwrap();
    sw.receive(&f.id, &f.frame, &mut rng).unwrap();
    sa.query_tx_status(&[[3; 32]], &mut rng).unwrap();
    sa.query_address(&mut rng).unwrap();
    sa.query_history(7, &mut rng).unwrap();
    put(dir, "session_from_bytes", "access-app", &sa.to_bytes().unwrap());
    put(dir, "session_from_bytes", "access-wallet", &sw.to_bytes().unwrap());
}
