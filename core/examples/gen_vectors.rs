//! Writes zeconnect v1 vectors as JSON: every random draw is recorded as
//! a named input, every protocol output as bytes. Used by the differential lane
//! (diff/connect_ref.py) and as published vectors.
//!
//! cargo run --example gen_vectors -- <count> > vectors.json

mod receivers;

use receivers::{ORCHARD, SAPLING};
use serde_json::{Value, json};
use zeconnect::crypto::{Entropy, sha256};
use zeconnect::handshake::{AppPairing, WalletPairing};
use zeconnect::messages::{
    AppHello, CAP_MAX_PAYMENTS, CAP_MULTI_RECIPIENT, CAP_NU63, CAP_HANDOFF_RETURN, CAP_LIFECYCLE, CAP_QUERIES, CAP_SWAPS, MAX_QUERY_TXIDS, Network, PaymentResult, RequestState, RequestStatusAnswer,
    ResultStatus, SwapDetails, SwapPaymentRequest, SwapPaymentResult, TxState, TxStatus, TxStatusAnswer, WalletHello,
};
use zeconnect::payment::{PaymentSpec, check_request};
use zeconnect::session::{Event, REKEY_RESEND_SECS, Session};
use zcash_address::unified::{self, Container, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

/// SHA-256(seed || counter) stream that records each draw.
struct Rec {
    seed: [u8; 32],
    ctr: u64,
    draws: Vec<Vec<u8>>,
}
impl Entropy for Rec {
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let b = sha256(&[&self.seed, &self.ctr.to_be_bytes()]);
            self.ctr += 1;
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        self.draws.push(buf.to_vec());
    }
}
impl Rec {
    fn new(seed: [u8; 32]) -> Self {
        Rec { seed, ctr: 0, draws: Vec::new() }
    }
    /// Takes the draws made since the last call, checking their sizes.
    fn take(&mut self, sizes: &[usize]) -> Vec<String> {
        let d: Vec<Vec<u8>> = std::mem::take(&mut self.draws);
        assert_eq!(d.iter().map(Vec::len).collect::<Vec<_>>(), sizes, "draw order changed");
        d.iter().map(hex::encode).collect()
    }
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

/// `expires` of every request to a wallet that declared `lifecycle`: between
/// 7 and 11 days after each case's `now` (§6.7: at most 14).
const EXPIRES: u64 = 1_800_900_000;

/// The `expires` a request in this session carries.
fn expires(ws: &Session) -> u64 {
    if ws.wallet_hello().lifecycle() { EXPIRES } else { 0 }
}

/// Case `i`; with `lifecycle`, one whose wallet declared it (§6.7): the
/// wallet confirms the pairing, each request carries `expires` and is asked
/// about while it waits and withdrawn before its result, a swap carries
/// `owed` and `quoted` and is asked about after its result, and a Revoke on
/// epoch 0's chain follows a result in epoch 1.
fn case(i: u32, lifecycle: bool) -> Value {
    let label: &[u8] = if lifecycle { b"zeconnect lifecycle vectors" } else { b"zeconnect vectors" };
    let seed = sha256(&[label, &i.to_be_bytes()]);
    let pick = |k: usize| seed[k] as u64;
    let names = ["Example App", "Ünïcode App ✓", "a", &"x".repeat(64)];
    let wallets = ["Example Wallet", "Another Wallet", "Ünïcode wallet ✓", &"w".repeat(64)];
    let relays = ["https://relay.example", "https://mailbox.example.org", "https://r.example:8443"];
    let now = 1_800_000_000 + pick(0) * 1000;
    let ttl = 1 + pick(1) % 300;
    // §2.2: the app asks for a return in even cases; the wallet declares
    // bit 5 unless i % 3 == 1. Case 4 sends no return_link to a wallet
    // without bit 5; 2 and 3 pair by code with a bit-5 wallet.
    let return_links = ["https://my-app.example/zeconnect/return", "https://a.b-c.example/x/y.z_~"];
    let return_link = i.is_multiple_of(2).then(|| return_links[(i as usize / 2) % 2].to_string());
    let app_hello = AppHello { app_name: names[i as usize % 4].into(), max_zat: 1 + pick(2) * 10_000_000, return_link };
    // `queries` in three cases of four, so every request state is covered.
    // A wallet without `nu63` (one case in 16) is sent no payment request:
    // every payable payee has an Orchard receiver (§6.2 rules 1, 7). It is
    // sent a swap request, and asked about it.
    let nu63 = i % 16 != 5;
    let caps = (pick(3) as u32 & CAP_MULTI_RECIPIENT)
        | if nu63 { CAP_NU63 } else { 0 }
        | if i % 4 != 3 { CAP_QUERIES } else { 0 };
    // `swaps` in cases 0, 1, 4, 5, …, so with and without `queries` (SWAP §2)
    let caps = caps | if i % 4 < 2 { CAP_SWAPS } else { 0 };
    let caps = caps | if i % 3 != 1 { CAP_HANDOFF_RETURN } else { 0 };
    let caps = caps | if lifecycle { CAP_LIFECYCLE | CAP_QUERIES } else { 0 };
    // a multi-recipient wallet is asked for 2 or 3 payments when max_zat
    // allows one zatoshi each; two of three such wallets declare a limit,
    // equal to the count or one above it (§6.1)
    let multi = caps & CAP_MULTI_RECIPIENT != 0;
    let n_payments = if multi && app_hello.max_zat >= 3 { 2 + (i as usize % 2) } else { 1 };
    let max_payments = if multi && i % 3 != 2 { (n_payments as u16 + (i as u16 / 2) % 2).max(2) } else { 0 };
    // test, regtest and main in turn, two cases each (§6.1)
    let (network, net_type, net_u8) = [
        (Network::Test, NetworkType::Test, 1),
        (Network::Regtest, NetworkType::Regtest, 2),
        (Network::Main, NetworkType::Main, 0),
    ][(i as usize / 2) % 3];
    let wallet_hello = WalletHello {
        wallet_name: wallets[(i as usize / 4) % 4].into(),
        network,
        caps: caps | if max_payments != 0 { CAP_MAX_PAYMENTS } else { 0 },
        max_payments,
    };
    let relay = relays[i as usize % 3];
    let ohttp_relays = ["https://ohttp.example", "https://relay.provider.example/zeconnect", "https://o.example:9443/g"];
    let ohttp_relay = ohttp_relays[(i as usize / 3) % 3];
    let keys_hash = sha256(&[&seed, b"ohttp-keys"]);
    let route = zeconnect::offer::Route { relay: relay.into(), ohttp_relay: ohttp_relay.into(), keys_hash };

    let mut ra = Rec::new(sha256(&[&seed, b"app"]));
    let mut rw = Rec::new(sha256(&[&seed, b"wallet"]));
    let (mut app, m0) = AppPairing::new(&route, app_hello.clone(), now, ttl, &mut ra).unwrap();
    let app_draws = ra.take(&[32, 32, 32]);
    let offer_text = app.offer_text().unwrap();
    let mut w = WalletPairing::from_offer_text(&offer_text, now, wallet_hello.clone()).unwrap();
    let m1 = w.on_msg0(&m0.frame, now, &mut rw).unwrap();
    let wallet_draws = rw.take(&[64, 32, 32]);
    let (pa, m2) = app.on_msg1(&m1.frame, now, &mut ra).unwrap();
    let app_draws2 = ra.take(&[64]);
    let pw = w.on_msg2(&m2.frame, now).unwrap();
    assert_eq!(pa.confirmation_code, pw.confirmation_code);
    assert_eq!(pa.handoff_return, pw.handoff_return);
    assert_eq!(pa.handoff_return.is_some(), app_hello.return_link.is_some() && wallet_hello.handoff_return());
    let (mut a, mut ws) = (pa.session, pw.session);

    // session: requests, results and queries in epoch 0; a rekey offered by
    // the app; in three cases of four a request and its result in epoch 1
    // and a rekey offered by the wallet; revoke. The payee is a UA with an
    // Orchard receiver (§6.2 rule 1); every other one also has a Sapling
    // receiver.
    let payee = |b: u8| {
        let k = b as usize % ORCHARD.len();
        let mut items = vec![Uitem::Data(Receiver::Orchard(ORCHARD[k]))];
        if (i as usize + b as usize) % 2 == 1 {
            items.insert(0, Uitem::Data(Receiver::Sapling(SAPLING[k])));
        }
        unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&net_type)
    };
    let mut steps = Vec::new();
    let amount = 1 + pick(4) % app_hello.max_zat.min(1_000_000);
    let long = "l".repeat(96);
    let labels = [None, Some("Ana"), Some("Zoë ✓ 東京"), Some(long.as_str())];
    let label = labels[i as usize % 4].map(String::from);
    // the first payee carries the label; each payee is paid amount / n, at least 1
    let specs: Vec<PaymentSpec> = (0..n_payments)
        .map(|j| PaymentSpec {
            address: payee(seed[5].wrapping_add(j as u8)),
            amount_zat: (amount / n_payments as u64).max(1),
            label: if j == 0 { label.clone() } else { None },
            transparent: false,
        })
        .collect();
    let k = (i - i / 4) as usize;
    let plan = if wallet_hello.queries() { PLANS[k % 8] } else { PLANS[[3, 5][(i as usize / 4) % 2]] };
    let txid = sha256(&[&seed, b"txid"]);
    let mut asked = None;
    if lifecycle {
        let f = ws.confirm_pairing().unwrap();
        assert_eq!(a.receive(&f.id, &f.frame, &mut ra).unwrap(), Event::PairingConfirmed);
        steps.push(json!({"from": "wallet", "type": 0x19, "body": "", "id": h(&f.id), "frame": h(&f.frame)}));
    }
    if nu63 {
        let rid = payment_steps(&specs, plan.0, txid, pick(6) as usize, &mut a, &mut ws, &mut ra, &mut rw, &mut steps);
        asked = Some((rid, txid));
    }
    if wallet_hello.swaps() {
        // the swap a wallet without `nu63` is asked about has the plan's result
        let status = if nu63 { None } else { Some(plan.0) };
        let swap = swap_steps(i, status, &seed, &app_hello, &mut a, &mut ws, &mut ra, &mut rw, &mut steps);
        asked = asked.or(Some(swap));
        if lifecycle {
            // withdrawn while it waits, and not built
            let report = Some((ResultStatus::NotBuilt, false));
            swap_steps(i, report, &seed, &app_hello, &mut a, &mut ws, &mut ra, &mut rw, &mut steps);
        }
    }
    if wallet_hello.queries() {
        query_steps(i, plan.1, &seed, asked.unwrap(), &specs, &mut a, &mut ws, &mut ra, &mut rw, &mut steps);
    }
    // answered in epoch 1, before the Revoke below
    let open = (lifecycle && i % 4 == 3)
        .then(|| request_step(&specs[..1], true, &mut a, &mut ws, &mut ra, &mut rw, &mut steps));
    let mut offer = a.start_rekey(now, &mut ra).unwrap();
    let rk_draw = ra.take(&[32]);
    if i % 2 == 1 {
        // the first offer expires unread at the mailbox; after
        // REKEY_RESEND_SECS the app sends the same key again (§5.3)
        steps.push(json!({
            "from": "app", "type": 0x30, "seed": rk_draw[0], "delivered": false,
            "id": h(&offer.id), "frame": h(&offer.frame),
        }));
        assert!(a.start_rekey(now + REKEY_RESEND_SECS - 1, &mut ra).is_err());
        offer = a.start_rekey(now + REKEY_RESEND_SECS, &mut ra).unwrap();
        ra.take(&[]);
    }
    steps.push(json!({"from": "app", "type": 0x30, "seed": rk_draw[0], "id": h(&offer.id), "frame": h(&offer.frame)}));
    let Event::Rekeyed { reply: Some(mut acc), .. } = ws.receive(&offer.id, &offer.frame, &mut rw).unwrap() else { panic!() };
    let acc_draw = rw.take(&[64]);
    if i % 4 == 2 {
        // the accept expires unread; the app's re-sent offer draws a copy of
        // it, the same ctR sealed under the previous epoch (§5.3)
        steps.push(json!({
            "from": "wallet", "type": 0x31, "eseed": acc_draw[0], "delivered": false,
            "id": h(&acc.id), "frame": h(&acc.frame),
        }));
        let again = a.start_rekey(now + REKEY_RESEND_SECS, &mut ra).unwrap();
        ra.take(&[]);
        steps.push(json!({"from": "app", "type": 0x30, "seed": rk_draw[0], "id": h(&again.id), "frame": h(&again.frame)}));
        let Event::Rekeyed { reply: Some(copy), .. } = ws.receive(&again.id, &again.frame, &mut rw).unwrap() else {
            panic!()
        };
        rw.take(&[]);
        steps.push(json!({
            "from": "wallet", "type": 0x31, "eseed": acc_draw[0], "copy": true, "id": h(&copy.id), "frame": h(&copy.frame),
        }));
        acc = copy;
    } else {
        steps.push(json!({"from": "wallet", "type": 0x31, "eseed": acc_draw[0], "id": h(&acc.id), "frame": h(&acc.frame)}));
    }
    assert!(matches!(a.receive(&acc.id, &acc.frame, &mut ra).unwrap(), Event::Rekeyed { reply: None, .. }));
    if i % 4 == 3 {
        // the accepter still holds its accept: it revokes on epoch 0's chain (§5.4)
        let result = open.map(|rid| {
            let res = PaymentResult { request_id: rid, status: ResultStatus::Broadcast, txid, reason: String::new() };
            (ws.send_result(&res).unwrap(), res)
        });
        let rv = ws.revoke().unwrap();
        assert_eq!(a.receive(&rv.id, &rv.frame, &mut ra).unwrap(), Event::RevokeBehind);
        if let Some((r, res)) = result {
            assert_eq!(a.receive(&r.id, &r.frame, &mut ra).unwrap(), Event::PaymentResult(res.clone()));
            steps.push(result_json(&res, &r));
        }
        steps.push(json!({"from": "wallet", "type": 0x20, "id": h(&rv.id), "frame": h(&rv.frame)}));
        a.accept_revoke().unwrap();
    } else {
        // epoch 1, a frame each way, then the wallet's own rekey (§5.3)
        epoch_steps(1, i, &seed, &specs, &mut a, &mut ws, &mut ra, &mut rw, &mut steps);
        let offer = ws.start_rekey(now + 1, &mut rw).unwrap();
        let seed_draw = rw.take(&[32]);
        steps.push(json!({"from": "wallet", "type": 0x30, "seed": seed_draw[0], "id": h(&offer.id), "frame": h(&offer.frame)}));
        let Event::Rekeyed { reply: Some(acc), .. } = a.receive(&offer.id, &offer.frame, &mut ra).unwrap() else { panic!() };
        let acc_draw = ra.take(&[64]);
        steps.push(json!({"from": "app", "type": 0x31, "eseed": acc_draw[0], "id": h(&acc.id), "frame": h(&acc.frame)}));
        assert!(matches!(ws.receive(&acc.id, &acc.frame, &mut rw).unwrap(), Event::Rekeyed { reply: None, .. }));
        match i % 4 {
            // the app, the accepter, revokes on epoch 1's chain (§5.4)
            0 => {
                let rv = a.revoke().unwrap();
                steps.push(json!({"from": "app", "type": 0x20, "id": h(&rv.id), "frame": h(&rv.frame)}));
                assert_eq!(ws.receive(&rv.id, &rv.frame, &mut rw).unwrap(), Event::RevokeBehind);
                ws.accept_revoke().unwrap();
            }
            // the wallet, the offerer, revokes in epoch 2
            1 => {
                let rv = ws.revoke().unwrap();
                steps.push(json!({"from": "wallet", "type": 0x20, "id": h(&rv.id), "frame": h(&rv.frame)}));
                assert_eq!(a.receive(&rv.id, &rv.frame, &mut ra).unwrap(), Event::Revoked);
            }
            // epoch 2, a frame each way, then the app revokes in it
            _ => {
                epoch_steps(2, i, &seed, &specs, &mut a, &mut ws, &mut ra, &mut rw, &mut steps);
                let rv = a.revoke().unwrap();
                steps.push(json!({"from": "app", "type": 0x20, "id": h(&rv.id), "frame": h(&rv.frame)}));
                assert_eq!(ws.receive(&rv.id, &rv.frame, &mut rw).unwrap(), Event::Revoked);
            }
        }
    }

    json!({
        "inputs": {
            "now": now, "ttl": ttl, "relay": relay, "ohttp_relay": ohttp_relay, "keys_hash": h(&keys_hash),
            "app_name": app_hello.app_name, "max_zat": app_hello.max_zat, "return_link": app_hello.return_link,
            "wallet_name": wallet_hello.wallet_name, "network": net_u8, "caps": wallet_hello.caps,
            "max_payments": wallet_hello.max_payments,
            "psk": app_draws[0], "ska_seed": app_draws[1], "n_a": app_draws[2],
            "eseed1": wallet_draws[0], "ske_seed": wallet_draws[1], "n_w": wallet_draws[2], "eseed2": app_draws2[0],
        },
        "outputs": {
            "offer_text": offer_text,
            "id0": h(&m0.id), "frame0": h(&m0.frame),
            "id1": h(&m1.id), "frame1": h(&m1.frame),
            "id2": h(&m2.id), "frame2": h(&m2.frame),
            "code": pa.confirmation_code,
            "handoff_return": pa.handoff_return,
        },
        "session": steps,
    })
}

/// What a wallet reports of a transaction: the result status and whether it
/// carries the txid.
type Report = (ResultStatus, bool);

/// For the request a case asks about: its result, and the state the wallet
/// then answers with. The two agree: a request a transaction was reported
/// for is never declined, not built or unknown after it, and keeps its txid.
/// `Unknown` is asked about a second request, which the wallet never received.
const PLANS: [(Report, RequestState); 8] = [
    ((ResultStatus::NotBuilt, false), RequestState::NotBuilt),
    ((ResultStatus::Declined, false), RequestState::Declined),
    ((ResultStatus::Broadcast, true), RequestState::Mined),
    ((ResultStatus::BuiltUnsent, true), RequestState::BuiltUnsent),
    ((ResultStatus::Broadcast, true), RequestState::Broadcast),
    ((ResultStatus::BuiltUnsent, false), RequestState::BuiltUnsent),
    ((ResultStatus::Broadcast, true), RequestState::Expired),
    ((ResultStatus::BuiltUnsent, true), RequestState::Unknown),
];

/// One PaymentRequest (§6.2), received by the wallet or lost in the mailbox;
/// the request id.
fn request_step(
    specs: &[PaymentSpec],
    delivered: bool,
    a: &mut Session,
    ws: &mut Session,
    ra: &mut Rec,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) -> [u8; 16] {
    let labels: Vec<Option<String>> = specs.iter().map(|s| s.label.clone()).collect();
    let (rid, f) = a.request_payment(specs, expires(ws), ra).unwrap();
    let rid_draw = ra.take(&[16]);
    assert_eq!(rid_draw[0], h(&rid));
    let code = a.request_code(&rid).unwrap();
    let w = ws.wallet_hello();
    let uri = zeconnect::payment::build_request(
        specs, w.network, ws.app_hello().max_zat, w.multi_recipient(), w.nu63(), w.max_payments(),
    )
    .unwrap();
    let mut step = json!({
        "from": "app", "type": 0x10, "request_id": rid_draw[0], "uri": uri, "labels": labels,
        "code": code, "id": h(&f.id), "frame": h(&f.frame),
    });
    if w.lifecycle() {
        step["expires"] = json!(EXPIRES);
    }
    if delivered {
        let ev = ws.receive(&f.id, &f.frame, rw).unwrap();
        let Event::PaymentRequest { uri: got, payments, expires: end, .. } = ev else { panic!() };
        assert_eq!((got, end), (uri, expires(ws)));
        assert_eq!(payments.iter().map(|p| p.label.clone()).collect::<Vec<_>>(), labels);
        assert_eq!(ws.request_code(&rid).unwrap(), code);
    } else {
        step["delivered"] = json!(false);
    }
    steps.push(step);
    rid
}

/// What a withdrawal finds (§6.7).
#[derive(Clone, Copy, PartialEq)]
enum Withdrawn {
    /// Held, and answered `NotBuilt` afterwards.
    Waiting,
    /// Held with signing begun: answered as it would have been.
    Signing,
    Unseen,
}

/// One RequestWithdraw (§6.7), to a wallet that declared `lifecycle`; `swap`
/// says of which kind the request is.
fn withdraw_step(
    rid: [u8; 16],
    swap: bool,
    found: Withdrawn,
    a: &mut Session,
    ws: &mut Session,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) {
    if !ws.wallet_hello().lifecycle() {
        return;
    }
    let f = a.withdraw_request(&rid).unwrap();
    let held = found != Withdrawn::Unseen;
    let want = if held { Event::RequestWithdrawn { request_id: rid, swap } } else { Event::Ignored };
    assert_eq!(ws.receive(&f.id, &f.frame, rw).unwrap(), want);
    let mut step = json!({
        "from": "app", "type": 0x18, "request_id": h(&rid), "body": h(&rid),
        "outcome": if held { "withdraw" } else { "ignored" }, "id": h(&f.id), "frame": h(&f.frame),
    });
    if found == Withdrawn::Signing {
        step["signing"] = json!(true);
    }
    steps.push(step);
}

/// A withdrawal before the result `status`: of a request still waiting for
/// `NotBuilt`, of one being signed when a transaction was built. A declined
/// request was answered before any withdrawal.
fn withdraw_before(
    rid: [u8; 16],
    swap: bool,
    status: ResultStatus,
    a: &mut Session,
    ws: &mut Session,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) {
    let found = match status {
        ResultStatus::Declined => return,
        ResultStatus::NotBuilt => Withdrawn::Waiting,
        ResultStatus::Broadcast | ResultStatus::BuiltUnsent => Withdrawn::Signing,
    };
    withdraw_step(rid, swap, found, a, ws, rw, steps);
}

/// A PaymentResult and the frame it was sent in.
fn result_json(res: &PaymentResult, r: &zeconnect::Outgoing) -> Value {
    let body = res.encode().unwrap();
    json!({
        "from": "wallet", "type": 0x11, "request_id": h(&res.request_id), "status": body[16], "txid": h(&res.txid),
        "reason": res.reason, "body": h(&body), "id": h(&r.id), "frame": h(&r.frame),
    })
}

/// A RequestStatusQuery about `asked` and its answer (§6.4). From a wallet
/// that declared `lifecycle` the answer ends with `swap`'s fields, all empty
/// for None.
#[allow(clippy::too_many_arguments)]
fn status_steps(
    asked: [u8; 16],
    state: RequestState,
    (txid, height): ([u8; 32], u32),
    swap: Option<SwapDetails>,
    a: &mut Session,
    ws: &mut Session,
    ra: &mut Rec,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) {
    let (qid, q) = a.query_request_status(asked, ra).unwrap();
    let qid_draw = ra.take(&[16]);
    assert_eq!(qid_draw[0], h(&qid));
    let Event::RequestStatusQuery(got) = ws.receive(&q.id, &q.frame, rw).unwrap() else { panic!() };
    assert_eq!((got.query_id, got.request_id), (qid, asked));
    let body = got.encode();
    steps.push(json!({
        "from": "app", "type": 0x12, "query_id": h(&qid), "request_id": h(&asked), "body": h(&body),
        "id": h(&q.id), "frame": h(&q.frame),
    }));
    let ans = RequestStatusAnswer { query_id: qid, request_id: asked, state, txid, height, swap: swap.clone() };
    let r = ws.answer_request_status(&ans).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, ra).unwrap(), Event::RequestStatus(ans.clone()));
    let lifecycle = ws.wallet_hello().lifecycle();
    let body = ans.encode(lifecycle).unwrap();
    let mut step = json!({
        "from": "wallet", "type": 0x13, "query_id": h(&qid), "request_id": h(&asked), "state": body[32],
        "txid": h(&txid), "height": height, "body": h(&body), "id": h(&r.id), "frame": h(&r.frame),
    });
    if lifecycle {
        let field = |f: fn(&SwapDetails) -> &String| json!(swap.as_ref().map_or("", |d| f(d)));
        step["provider"] = field(|d| &d.provider);
        step["deposit_address"] = field(|d| &d.deposit_address);
        step["deposit_memo"] = field(|d| &d.deposit_memo);
        step["reference"] = field(|d| &d.reference);
        step["quoted"] = field(|d| &d.quoted);
    }
    steps.push(step);
}

/// Asks a wallet that declared `lifecycle` about a request it has not
/// decided: waiting (§6.7).
fn waiting_steps(rid: [u8; 16], a: &mut Session, ws: &mut Session, ra: &mut Rec, rw: &mut Rec, steps: &mut Vec<Value>) {
    if ws.wallet_hello().lifecycle() {
        status_steps(rid, RequestState::Waiting, ([0; 32], 0), None, a, ws, ra, rw, steps);
    }
}

/// One PaymentRequest and its result (§6.2, §6.3), asked about and withdrawn
/// in between when the wallet declared `lifecycle`; the request id.
#[allow(clippy::too_many_arguments)]
fn payment_steps(
    specs: &[PaymentSpec],
    (status, with_txid): Report,
    txid: [u8; 32],
    reason: usize,
    a: &mut Session,
    ws: &mut Session,
    ra: &mut Rec,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) -> [u8; 16] {
    let rid = request_step(specs, true, a, ws, ra, rw, steps);
    waiting_steps(rid, a, ws, ra, rw, steps);
    withdraw_before(rid, false, status, a, ws, rw, steps);
    let reasons = ["", "insufficient funds", "réseau ✓", &"r".repeat(200)];
    let reason = if status == ResultStatus::Broadcast { "" } else { reasons[reason % 4] };
    let txid = if with_txid { txid } else { [0; 32] };
    let res = PaymentResult { request_id: rid, status, txid, reason: reason.into() };
    let r = ws.send_result(&res).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, ra).unwrap(), Event::PaymentResult(res.clone()));
    steps.push(result_json(&res, &r));
    rid
}

/// A frame from the app and one from the wallet, in epoch `e`: a request and
/// its result, a swap request to a wallet without `nu63`.
#[allow(clippy::too_many_arguments)]
fn epoch_steps(
    e: u32,
    i: u32,
    seed: &[u8; 32],
    specs: &[PaymentSpec],
    a: &mut Session,
    ws: &mut Session,
    ra: &mut Rec,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) {
    let seed = sha256(&[seed, b"epoch", &e.to_be_bytes()]);
    if ws.wallet_hello().nu63() {
        let txid = sha256(&[&seed, b"txid"]);
        payment_steps(&specs[..1], (ResultStatus::Broadcast, true), txid, 0, a, ws, ra, rw, steps);
    } else {
        let app_hello = ws.app_hello().clone();
        swap_steps(i, None, &seed, &app_hello, a, ws, ra, rw, steps);
    }
}

/// One SwapPaymentRequest and its result (SWAP §2), `report` or one chosen by
/// `i`; the request id and the deposit's txid. Every result status appears
/// across cases, with and without a memo and a reference. An asset in a
/// namespace with no form in this version (rule 3) is refused with status 2.
#[allow(clippy::too_many_arguments)]
fn swap_steps(
    i: u32,
    report: Option<Report>,
    seed: &[u8; 32],
    app_hello: &AppHello,
    a: &mut Session,
    ws: &mut Session,
    ra: &mut Rec,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) -> ([u8; 16], [u8; 32]) {
    let longest = format!("{}:{}/{}:{}", "a".repeat(8), "R".repeat(32), "b".repeat(8), "x".repeat(128));
    let assets = [
        "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "sui:mainnet/coin:0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7%3A%3Ausdc%3A%3AUSDC",
        longest.as_str(),
    ];
    let k = (i as usize / 4) % 4;
    let asset = assets[k];
    // each an address on its asset's chain
    let long_recipient = "r".repeat(128);
    let recipient = [
        "0xf842d34a6ee667a6ada37791dcc030e6c0ec2eb2",
        "So11111111111111111111111111111111111111112",
        "0x02a212de6a9dfa3a69e22387acfbafbb1a9e591bd9d636e7895dcfc8de05f331",
        long_recipient.as_str(),
    ][k];
    let long_label = "l".repeat(96);
    let labels = ["", "Ana", "Zoë ✓ 東京", long_label.as_str()];
    let label = labels[(i as usize + i as usize / 4) % 4];
    let zat = 1 + (seed[7] as u64 * 7919) % app_hello.max_zat;
    let lifecycle = ws.wallet_hello().lifecycle();
    let amounts = [("10", "9.985"), ("", "0.000000000000000001"), ("120.50", ""), ("0.05", "0.0499")];
    let (owed, quoted) = if lifecycle { amounts[(i as usize / 9) % 4] } else { ("", "") };
    let req = SwapPaymentRequest {
        request_id: [0; 16],
        zat,
        asset: asset.into(),
        recipient: recipient.into(),
        label: label.into(),
        expires: expires(ws),
        owed: owed.into(),
    };
    let (rid, f) = a.request_swap_payment(&req, ra).unwrap();
    let rid_draw = ra.take(&[16]);
    let Event::SwapPaymentRequest(got) = ws.receive(&f.id, &f.frame, rw).unwrap() else { panic!() };
    assert_eq!(got, SwapPaymentRequest { request_id: rid, ..req.clone() });
    let body = got.encode(app_hello.max_zat, lifecycle).unwrap();
    let mut step = json!({
        "from": "app", "type": 0x16, "request_id": rid_draw[0], "zat": zat, "asset": asset,
        "recipient": recipient, "label": label, "body": h(&body), "id": h(&f.id), "frame": h(&f.frame),
    });
    if lifecycle {
        step["expires"] = json!(EXPIRES);
        step["owed"] = json!(owed);
    }
    steps.push(step);
    waiting_steps(rid, a, ws, ra, rw, steps);
    let txid = sha256(&[seed, b"deposit"]);
    let reports = [
        [(ResultStatus::Broadcast, true), (ResultStatus::Declined, false)],
        [(ResultStatus::BuiltUnsent, false), (ResultStatus::Broadcast, true)],
        [(ResultStatus::NotBuilt, false), (ResultStatus::BuiltUnsent, true)],
        [(ResultStatus::NotBuilt, false), (ResultStatus::NotBuilt, false)],
    ];
    let (status, with_txid) = report.unwrap_or(reports[k][i as usize % 2]);
    assert!(k != 3 || status == ResultStatus::NotBuilt, "an asset with no form in this version is refused");
    withdraw_before(rid, true, status, a, ws, rw, steps);
    let built = |status, txid| SwapPaymentResult {
        request_id: rid,
        status,
        txid,
        provider: if i.is_multiple_of(3) { "near-intents".into() } else { "p".repeat(64) },
        deposit_address: "t1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe".into(),
        deposit_memo: if i.is_multiple_of(2) { String::new() } else { "m".repeat(128) },
        reference: if (i / 4).is_multiple_of(2) { String::new() } else { "0x".to_string() + &h(&txid) },
        reason: String::new(),
        quoted: quoted.into(),
    };
    let none = |status, reason: &str| SwapPaymentResult {
        request_id: rid,
        status,
        txid: [0; 32],
        provider: String::new(),
        deposit_address: String::new(),
        deposit_memo: String::new(),
        reference: String::new(),
        reason: reason.into(),
        quoted: String::new(),
    };
    let sent_txid = if with_txid { txid } else { [0; 32] };
    let res = match status {
        ResultStatus::Broadcast => built(status, sent_txid),
        ResultStatus::Declined => none(status, "declined"),
        ResultStatus::NotBuilt => none(status, "no provider carries the asset"),
        ResultStatus::BuiltUnsent => {
            SwapPaymentResult { reason: "broadcast timed out".into(), ..built(status, sent_txid) }
        }
    };
    let r = ws.send_swap_result(&res).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, ra).unwrap(), Event::SwapPaymentResult(res.clone()));
    let body = res.encode(lifecycle).unwrap();
    let mut step = json!({
        "from": "wallet", "type": 0x17, "request_id": h(&rid), "status": body[16], "txid": h(&res.txid),
        "provider": res.provider, "deposit_address": res.deposit_address, "deposit_memo": res.deposit_memo,
        "reference": res.reference, "reason": res.reason, "body": h(&body), "id": h(&r.id), "frame": h(&r.frame),
    });
    if lifecycle {
        step["quoted"] = json!(res.quoted);
    }
    steps.push(step);
    if lifecycle {
        // the result again, as an app that lost it asks: with the swap's
        // fields, then from a wallet that no longer holds them (SWAP §2)
        let details = SwapDetails {
            provider: res.provider,
            deposit_address: res.deposit_address,
            deposit_memo: res.deposit_memo,
            reference: res.reference,
            quoted: res.quoted,
        };
        let (state, height, held) = match status {
            ResultStatus::Broadcast => (RequestState::Mined, 2_000_000 + i, vec![Some(details), None]),
            ResultStatus::BuiltUnsent => (RequestState::BuiltUnsent, 0, vec![Some(details), None]),
            ResultStatus::Declined => (RequestState::Declined, 0, vec![None]),
            ResultStatus::NotBuilt => (RequestState::NotBuilt, 0, vec![None]),
        };
        for swap in held {
            status_steps(rid, state, (res.txid, height), swap, a, ws, ra, rw, steps);
        }
    }
    (rid, txid)
}

const TX_STATES: [TxState; 5] = [TxState::Mined, TxState::Waiting, TxState::Expired, TxState::Absent, TxState::Unread];

/// One RequestStatusQuery about `asked`, a request and its transaction's id,
/// answered with `state`, then one TxStatusQuery and its answer (§6.4, §6.5).
#[allow(clippy::too_many_arguments)]
fn query_steps(
    i: u32,
    state: RequestState,
    seed: &[u8; 32],
    (rid, txid): ([u8; 16], [u8; 32]),
    specs: &[PaymentSpec],
    a: &mut zeconnect::session::Session,
    ws: &mut zeconnect::session::Session,
    ra: &mut Rec,
    rw: &mut Rec,
    steps: &mut Vec<Value>,
) {
    // Unknown is answered only for a request the wallet never received, and
    // asked only about one the app sent in this session (§6.4): the app
    // sends a second request whose frame is lost in the mailbox, and
    // withdraws it when it can.
    let asked = if state == RequestState::Unknown {
        let lost = request_step(specs, false, a, ws, ra, rw, steps);
        withdraw_step(lost, false, Withdrawn::Unseen, a, ws, rw, steps);
        lost
    } else {
        rid
    };
    // k counts the cases with queries before this one (every fourth has none)
    let k = (i - i / 4) as usize;
    let (txid, height) = match state {
        RequestState::Declined | RequestState::NotBuilt | RequestState::Unknown => ([0; 32], 0),
        RequestState::BuiltUnsent if !PLANS[k % 8].0.1 => ([0; 32], 0),
        RequestState::Mined => (txid, 2_000_000 + i),
        _ => (txid, 0),
    };
    status_steps(asked, state, (txid, height), None, a, ws, ra, rw, steps);

    // the largest query that fits once, small ones otherwise
    let k = if i % 8 == 5 { MAX_QUERY_TXIDS } else { 1 + seed[7] as usize % 5 };
    let txids: Vec<[u8; 32]> = (0..k as u32).map(|j| sha256(&[seed, b"tx", &j.to_be_bytes()])).collect();
    let (qid, q) = a.query_tx_status(&txids, ra).unwrap();
    ra.take(&[16]);
    let Event::TxStatusQuery(got) = ws.receive(&q.id, &q.frame, rw).unwrap() else { panic!() };
    assert_eq!(got.txids, txids);
    let body = got.encode().unwrap();
    steps.push(json!({
        "from": "app", "type": 0x14, "query_id": h(&qid), "txids": txids.iter().map(|t| h(t)).collect::<Vec<_>>(),
        "body": h(&body), "id": h(&q.id), "frame": h(&q.frame),
    }));
    let entries: Vec<TxStatus> = txids
        .iter()
        .enumerate()
        .map(|(j, t)| {
            let state = TX_STATES[(i as usize + j) % 5];
            let held = matches!(state, TxState::Mined | TxState::Waiting | TxState::Expired);
            TxStatus {
                txid: *t,
                state,
                height: if state == TxState::Mined { 2_100_000 + j as u32 } else { 0 },
                received_zat: if held && j % 2 == 0 { 1_000 * (j as u64 + 1) } else { 0 },
            }
        })
        .collect();
    let ans = TxStatusAnswer { query_id: qid, entries };
    let r = ws.answer_tx_status(&ans).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, ra).unwrap(), Event::TxStatus(ans.clone()));
    let body = ans.encode().unwrap();
    let entries: Vec<Value> = ans
        .entries
        .iter()
        .map(|e| {
            json!({"txid": h(&e.txid), "state": TX_STATES.iter().position(|s| *s == e.state).unwrap(),
                   "height": e.height, "received_zat": e.received_zat})
        })
        .collect();
    steps.push(json!({
        "from": "wallet", "type": 0x15, "query_id": h(&qid), "entries": entries, "body": h(&body),
        "id": h(&r.id), "frame": h(&r.frame),
    }));
}

/// PaymentRequest bodies this library's app side does not make, a memo and a
/// message among them, with what a wallet reads from each: its payments, or
/// `null` for a request it refuses (§6.2 rules 6 and 8, §6.7).
fn request_bodies() -> Vec<Value> {
    let ua = |k: usize| {
        let items = vec![Uitem::Data(Receiver::Orchard(ORCHARD[k]))];
        unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&NetworkType::Test)
    };
    let memo = |m: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m)
    };
    let one = |rest: String| format!("zcash:{}?amount=0.0001{rest}", ua(0));
    let mut no_memo = vec![0u8; 512];
    no_memo[0] = 0xF6;
    let mut future = no_memo.clone();
    future[511] = 1;
    let longest = "é".repeat(256);
    let taken = [
        (one(format!("&memo={}&message=Dinner%20split", memo("Thanks!\nZoë ✓".as_bytes()))), 0),
        (one(format!("&label=Ana&memo={}", memo(b"padded\0\0"))), EXPIRES),
        (one(format!("&memo={}", memo(longest.as_bytes()))), 1),
        (one(format!("&memo={}", memo(&no_memo))), 0),
        (one(format!("&memo={}&message=", memo(b""))), u64::MAX),
        (one("&message=Zo%C3%AB&x-note=ignored".into()), 0),
        (
            format!(
                "zcash:?address={}&amount=0.0001&memo={}&address.1={}&amount.1=0.0002&memo.1={}&message.1=two",
                ua(1), memo(b"first"), ua(2), memo(b"second"),
            ),
            EXPIRES,
        ),
    ];
    let refused = [
        one(format!("&memo={}", memo(&future))),
        one(format!("&memo={}", memo(&[0xFF, 1]))),
        one(format!("&memo={}", memo(&[0xF5]))),
        one(format!("&memo={}", memo(b"a\xC3"))),
        one(format!("&memo={}", memo(b"a\0b"))),
        one(format!("&memo={}", memo(b"a\r\nb"))),
        one(format!("&memo={}", memo("a\u{202E}b".as_bytes()))),
        one(format!("&memo={}", memo("a\u{200B}b".as_bytes()))),
        one("&message=a%0Ab".into()),
        one("&req-memo=YQ".into()),
        one("&memo=YR".into()),
        format!(
            "zcash:?address={}&amount=0.0001&memo={}&address.1={}&amount.1=0.0002&memo.1={}",
            ua(1), memo(b"first"), ua(2), memo(&[0xFF]),
        ),
    ];
    let max_zat = 1_000_000;
    let caps = CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES;
    let entry = |k: usize, uri: String, expires: u64, payments: Value| {
        let request_id = sha256(&[b"zeconnect request vectors", &(k as u32).to_be_bytes()])[..16].to_vec();
        let mut body = request_id.clone();
        body.extend_from_slice(&(uri.len() as u16).to_be_bytes());
        body.extend_from_slice(uri.as_bytes());
        if expires != 0 {
            body.extend_from_slice(&expires.to_be_bytes());
        }
        json!({
            "network": 1, "caps": caps | if expires != 0 { CAP_LIFECYCLE } else { 0 }, "max_payments": 0,
            "max_zat": max_zat, "request_id": h(&request_id), "uri": uri, "expires": expires,
            "body": h(&body), "payments": payments,
        })
    };
    let check = |uri: &str| check_request(uri, Network::Test, max_zat, true, true, 0);
    let mut out = Vec::new();
    for (uri, expires) in taken {
        let payments: Vec<Value> = check(&uri)
            .unwrap()
            .into_iter()
            .map(|p| {
                json!({"address": p.address, "amount_zat": p.amount_zat, "label": p.label, "memo": p.memo, "message": p.message})
            })
            .collect();
        out.push(entry(out.len(), uri, expires, payments.into()));
    }
    for uri in refused {
        assert!(check(&uri).is_err(), "{uri}");
        out.push(entry(out.len(), uri, 0, Value::Null));
    }
    out
}

/// `owed` and `quoted` strings (SWAP §2), and those refused as either.
fn asset_amounts() -> Value {
    let (long, longer) = (format!("1.{}", "0".repeat(38)), format!("1.{}", "0".repeat(39)));
    let taken = ["1", "10", "0.5", "0.05", "12.50", "100000", "0.000000000000000001", long.as_str()];
    let refused = ["0", "0.0", "00", "01", "00.5", ".5", "5.", ".", "1.2.3", "-1", "+1", "1e3", "1,5", " 1", "1 ", "\u{661}", longer.as_str()];
    let ok = |s: &str| {
        let req = SwapPaymentRequest {
            request_id: [1; 16],
            zat: 1,
            asset: "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
            recipient: "0xf842d34a6ee667a6ada37791dcc030e6c0ec2eb2".into(),
            label: String::new(),
            expires: EXPIRES,
            owed: s.into(),
        };
        req.encode(1, true).is_ok()
    };
    assert!(taken.iter().all(|s| ok(s)) && !refused.iter().any(|s| ok(s)));
    json!({"accepted": taken, "refused": refused})
}

fn main() {
    let n: u32 = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(16);
    let mut cases: Vec<Value> = (0..n).map(|i| case(i, false)).collect();
    // one case in four more, over every residue the plans are chosen by
    let lifecycle: Vec<Value> = (0..n / 4).map(|j| case(9 * j, true)).collect();
    if n >= 16 {
        for (link, bit5) in [(true, true), (true, false), (false, true), (false, false)] {
            assert!(
                cases.iter().any(|c| c["inputs"]["return_link"].is_string() == link
                    && (c["inputs"]["caps"].as_u64().unwrap() & CAP_HANDOFF_RETURN as u64 != 0) == bit5),
                "vectors must cover return_link {link} with bit 5 {bit5}"
            );
        }
        // a wallet without nu63 is sent no payment request
        let nu63 = |c: &Value| c["inputs"]["caps"].as_u64().unwrap() & CAP_NU63 as u64 != 0;
        assert!(cases.iter().any(nu63) && !cases.iter().all(nu63), "vectors must cover wallets with and without nu63");
        for c in cases.iter().filter(|c| !nu63(c)) {
            let ss = c["session"].as_array().unwrap();
            assert!(ss.iter().all(|s| s["type"] != 0x10) && ss.iter().any(|s| s["type"] == 0x13));
        }
        // rekeys offered by each side, and frames of each side in the epoch after
        let body = |s: &Value| matches!(s["type"].as_u64().unwrap(), 0x10..=0x17);
        for c in cases.iter().enumerate().filter(|(i, _)| i % 4 != 3).map(|(_, c)| c) {
            let epochs: Vec<&[Value]> = c["session"].as_array().unwrap().split(|s| s["type"] == 0x31).collect();
            let last = epochs.len() - 2; // the epoch between the last two accepts
            for from in ["app", "wallet"] {
                assert!(epochs[last].iter().any(|s| body(s) && s["from"] == from), "a frame from the {from} in epoch 1");
            }
            assert!(epochs[last].iter().any(|s| s["type"] == 0x30 && s["from"] == "wallet"), "a rekey offered by the wallet");
        }
        // every network, and regtest with an Orchard-only payee and an Orchard+Sapling payee
        for net in [0, 1, 2] {
            assert!(cases.iter().any(|c| c["inputs"]["network"] == net), "vectors must cover network {net}");
        }
        let regtest_uris: Vec<&str> = cases
            .iter()
            .filter(|c| c["inputs"]["network"] == 2)
            .flat_map(|c| c["session"].as_array().unwrap().iter())
            .filter(|s| s["type"] == 0x10)
            .map(|s| s["uri"].as_str().unwrap())
            .collect();
        let regtest_payees: Vec<Vec<Receiver>> = regtest_uris
            .iter()
            .flat_map(|u| zip321::TransactionRequest::from_uri(u).unwrap().payments().values().cloned().collect::<Vec<_>>())
            .map(|p| {
                let (_, _, ua) = unified::Address::decode(&p.recipient_address().encode()).unwrap();
                ua.items()
            })
            .collect();
        let has = |r: &[Receiver], sapling: bool| {
            r.iter().any(|x| matches!(x, Receiver::Orchard(_))) && r.iter().any(|x| matches!(x, Receiver::Sapling(_))) == sapling
        };
        assert!(regtest_payees.iter().any(|r| has(r, false)), "a regtest Orchard-only payee");
        assert!(regtest_payees.iter().any(|r| has(r, true)), "a regtest Orchard+Sapling payee");
        let results: Vec<(u64, bool)> = cases
            .iter()
            .flat_map(|c| c["session"].as_array().unwrap().iter())
            .filter(|s| s["type"] == 0x11)
            .map(|s| (s["status"].as_u64().unwrap(), s["txid"].as_str().unwrap().bytes().all(|b| b == b'0')))
            .collect();
        for want in [(0, false), (1, true), (2, true), (3, false), (3, true)] {
            assert!(results.contains(&want), "vectors must cover result {want:?}");
        }
        let steps = || cases.iter().flat_map(|c| c["session"].as_array().unwrap().iter());
        let mut req_states: Vec<(u64, bool)> = steps()
            .filter(|s| s["type"] == 0x13)
            .map(|s| (s["state"].as_u64().unwrap(), s["txid"].as_str().unwrap().bytes().all(|b| b == b'0')))
            .collect();
        req_states.sort();
        req_states.dedup();
        assert_eq!(
            req_states,
            vec![(0, false), (1, true), (2, true), (3, false), (3, true), (4, false), (5, false), (6, true)],
            "vectors must cover every request state"
        );
        let mut tx_states: Vec<u64> = steps()
            .filter(|s| s["type"] == 0x15)
            .flat_map(|s| s["entries"].as_array().unwrap().iter().map(|e| e["state"].as_u64().unwrap()))
            .collect();
        tx_states.sort();
        tx_states.dedup();
        assert_eq!(tx_states, vec![0, 1, 2, 3, 4], "vectors must cover every tx state");
        assert!(
            steps().any(|s| s["type"] == 0x14 && s["txids"].as_array().unwrap().len() == MAX_QUERY_TXIDS),
            "vectors must include a query of {MAX_QUERY_TXIDS} txids"
        );
        // every unknown (6) names a request the app sent in that case and never delivered
        for c in &cases {
            let ss = c["session"].as_array().unwrap();
            for a in ss.iter().filter(|s| s["type"] == 0x13 && s["state"] == 6) {
                assert!(
                    ss.iter().any(|s| s["type"] == 0x10 && s["delivered"] == false && s["request_id"] == a["request_id"]),
                    "unknown must answer a request sent in the session and lost"
                );
            }
        }
        // max_payments: absent on a multi-recipient wallet, declared above the
        // count, declared equal to it; requests of 1, 2 and 3 payments
        let mut limits: Vec<(u64, usize)> = cases
            .iter()
            .flat_map(|c| {
                let max = c["inputs"]["max_payments"].as_u64().unwrap();
                c["session"].as_array().unwrap().iter().filter(|s| s["type"] == 0x10).map(move |s| {
                    (max, s["labels"].as_array().unwrap().len())
                })
            })
            .collect();
        let counts: Vec<usize> = limits.iter().map(|l| l.1).collect();
        assert!([1, 2, 3].iter().all(|n| counts.contains(n)), "vectors must ask for 1, 2 and 3 payments");
        limits.retain(|l| l.1 > 1);
        assert!(limits.iter().any(|l| l.0 == 0), "a multi-payment request with no declared limit");
        assert!(limits.iter().any(|l| l.0 as usize == l.1), "a request at the declared limit");
        assert!(limits.iter().any(|l| l.0 as usize > l.1), "a request under the declared limit");
        assert!(limits.contains(&(3, 3)), "3 payments at a declared limit of 3");
        assert!(steps().any(|s| s["type"] == 0x30 && s["delivered"] == false), "a re-sent rekey offer");
        // SWAP §2: wallets with and without `swaps`; every result status, a
        // built-unsent deposit with and without its txid; memo, reference
        // and label each empty and at their longest
        let swaps = cases.iter().filter(|c| c["inputs"]["caps"].as_u64().unwrap() & CAP_SWAPS as u64 != 0).count();
        assert!(swaps > 0 && swaps < cases.len(), "vectors must cover wallets with and without swaps");
        let mut swap_results: Vec<(u64, bool)> = steps()
            .filter(|s| s["type"] == 0x17)
            .map(|s| (s["status"].as_u64().unwrap(), s["txid"].as_str().unwrap().bytes().all(|b| b == b'0')))
            .collect();
        swap_results.sort();
        swap_results.dedup();
        assert_eq!(swap_results, vec![(0, false), (1, true), (2, true), (3, false), (3, true)], "every swap result");
        let built = || steps().filter(|s| s["type"] == 0x17 && s["provider"] != "");
        for f in ["deposit_memo", "reference"] {
            assert!(built().any(|s| s[f] == ""), "a built deposit with no {f}");
            assert!(built().any(|s| s[f].as_str().unwrap().len() >= 66), "a built deposit with a long {f}");
        }
        let swap_labels: Vec<usize> = steps().filter(|s| s["type"] == 0x16).map(|s| s["label"].as_str().unwrap().len()).collect();
        assert!(swap_labels.contains(&0) && swap_labels.contains(&96), "swap labels empty and of 96 bytes");
        assert!(steps().any(|s| s["type"] == 0x16 && s["recipient"].as_str().unwrap().len() == 128), "a 128-byte recipient");
        assert!(steps().any(|s| s["type"] == 0x16 && s["asset"].as_str().unwrap().len() == 179), "a 179-byte asset");
        assert!(steps().any(|s| s["type"] == 0x31 && s["copy"] == true), "a lost rekey accept sent again");
        let labels: Vec<&Value> = steps().filter(|s| s["type"] == 0x10).map(|s| &s["labels"][0]).collect();
        assert!(labels.iter().any(|l| l.is_null()) && labels.iter().any(|l| l.as_str().is_some_and(|l| l.len() == 96)));
        // §6.7: `expires` with each kind of request to a wallet that declared
        // `lifecycle` and with none to another; a withdrawal of each kind while
        // the request waits (then not built) and once it is being signed (then
        // built), and of one never received
        let steps_of = |cs: &'static str, c: &Value| -> Vec<Value> {
            c["session"].as_array().unwrap().iter().filter(|s| s["from"] == cs).cloned().collect()
        };
        for c in &cases {
            assert!(steps_of("app", c).iter().all(|s| s["expires"].is_null() && s["type"] != 0x18));
        }
        let mut seen = std::collections::BTreeSet::new();
        for c in &lifecycle {
            let app = steps_of("app", c);
            let wallet = steps_of("wallet", c);
            for s in app.iter().filter(|s| s["type"] == 0x10 || s["type"] == 0x16) {
                assert_eq!(s["expires"], EXPIRES);
            }
            for w in app.iter().filter(|s| s["type"] == 0x18) {
                let of = |s: &&Value| s["request_id"] == w["request_id"];
                let request = app.iter().find(of).unwrap();
                let status = wallet.iter().find(|s| of(s) && s["state"] != 7).map(|r| (r["type"].as_u64(), r["status"].as_u64(), r["state"].as_u64()));
                let (_, status, state) = status.unwrap();
                assert_eq!((w["outcome"] == "ignored", w["signing"] == true), (state.is_some(), matches!(status, Some(0 | 3))));
                seen.insert((request["type"].as_u64().unwrap(), request["delivered"] == false, status, state));
            }
        }
        for want in [
            (0x10, false, Some(2), None),
            (0x16, false, Some(2), None),
            (0x10, false, Some(0), None),
            (0x16, false, Some(0), None),
            (0x10, true, None, Some(6)),
        ] {
            assert!(seen.contains(&want), "vectors must withdraw {want:?}, have {seen:?}");
        }
        // the wallet's return and no return beside a PairingConfirmed (§2.2, §6.7)
        for returned in [true, false] {
            assert!(lifecycle.iter().any(|c| c["outputs"]["handoff_return"].is_string() == returned));
        }
        // declined or not built, from a wallet with `lifecycle` and from one without
        for cs in [&cases, &lifecycle] {
            let ended = |s: &Value| s["type"] == 0x13 && (s["state"] == 1 || s["state"] == 2);
            assert!(cs.iter().any(|c| c["session"].as_array().unwrap().iter().any(ended)));
        }
        let all = |ty: u64| lifecycle.iter().flat_map(move |c| c["session"].as_array().unwrap().iter().filter(move |s| s["type"] == ty));
        // the wallet's first frame confirms the pairing
        assert!(lifecycle.iter().all(|c| steps_of("wallet", c)[0]["type"] == 0x19));
        // a waiting request of each kind, and a swap's details held and forgotten in each built state
        for ty in [0x10, 0x16] {
            assert!(all(0x13).any(|s| s["state"] == 7 && all(ty).any(|r| r["request_id"] == s["request_id"])), "{ty:#x} waiting");
        }
        for state in [3, 4] {
            for held in [true, false] {
                let swap = |s: &&Value| s["state"] == state && all(0x16).any(|r| r["request_id"] == s["request_id"]);
                assert!(all(0x13).filter(swap).any(|s| (s["provider"] != "") == held), "state {state}, details {held}");
            }
        }
        assert!(all(0x16).any(|s| s["owed"] != "") && all(0x16).any(|s| s["owed"] == ""), "owed given and not");
        assert!(all(0x17).any(|s| s["quoted"] != ""), "an amount quoted");
        // a Revoke of epoch 0 after a result in epoch 1 (§5.4)
        assert!(lifecycle.iter().any(|c| {
            let types: Vec<u64> = c["session"].as_array().unwrap().iter().map(|s| s["type"].as_u64().unwrap()).collect();
            types.ends_with(&[0x31, 0x11, 0x20])
        }));
    }
    cases.extend(lifecycle);
    println!("{}", serde_json::to_string_pretty(&json!({"version": 1, "cases": cases, "requests": request_bodies(), "asset_amounts": asset_amounts()})).unwrap());
}
