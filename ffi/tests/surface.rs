//! The task-level surface, driven only through what a host can call.

use zeconnect_ffi::*;
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

const T: NetworkType = NetworkType::Test;
const NOW: u64 = 1_800_000_000;

fn orchard_ua(b: u8) -> String {
    let items = vec![Uitem::Data(Receiver::Orchard([b; 43]))];
    unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&T)
}
fn sapling(b: u8) -> String {
    ZcashAddress::from_sapling(T, [b; 43]).encode()
}
fn transparent() -> String {
    ZcashAddress::from_transparent_p2pkh(T, [7; 20]).encode()
}
fn tex() -> String {
    ZcashAddress::from_tex(T, [9; 20]).encode()
}

fn got(o: &Outgoing) -> Fetched {
    Fetched { id: o.id.clone(), frame: o.frame.clone() }
}

fn wallet(multi: bool) -> WalletHello {
    wallet_caps(multi, true)
}
fn wallet_caps(multi: bool, nu63: bool) -> WalletHello {
    WalletHello { wallet_name: "Test Wallet".into(), network: Network::Test, multi_recipient: multi, nu63, queries: true, max_payments: 0, swaps: false, handoff_return: false, access: false, view_only: false, lifecycle: false }
}
fn orchard_sapling_ua(b: u8) -> String {
    let items = vec![Uitem::Data(Receiver::Orchard([b; 43])), Uitem::Data(Receiver::Sapling([b; 43]))];
    unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&T)
}
fn route() -> MailboxRoute {
    MailboxRoute { relay: "https://relay.invalid".into(), ohttp_relay: "https://ohttp.invalid".into(), keys_hash: vec![5; 32] }
}

fn app() -> AppHello {
    AppHello { app_name: "Example App".into(), max_zat: 1_000_000_000, return_link: None }
}

/// Pairs over an in-memory mailbox; returns (app session, wallet session).
fn pair(multi: bool) -> (std::sync::Arc<Session>, std::sync::Arc<Session>, String, String) {
    pair_with(wallet(multi))
}
fn pair_with(hello: WalletHello) -> (std::sync::Arc<Session>, std::sync::Arc<Session>, String, String) {
    let a = AppPairing::new(route(), app(), NOW, 120).unwrap();
    let m0 = a.msg0();
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW + 1, hello.clone()).unwrap();
    let scanned = w.offer().unwrap();
    assert_eq!(scanned.msg0_id, m0.id);
    assert_eq!(scanned.app_name, "Example App");
    assert_eq!(scanned.route, route());
    let m1 = w.on_msg0(got(&m0), NOW + 1).unwrap();
    assert_eq!(a.offer().unwrap().msg1_id, m1.id);
    assert!(matches!(a.session(), Err(ConnectError::State { .. })));
    let ap = a.on_msg1(got(&m1), NOW + 2).unwrap();
    assert_eq!(scanned.msg2_id, ap.msg2.id);
    assert!(matches!(w.session(), Err(ConnectError::State { .. })));
    let wp = w.on_msg2(got(&ap.msg2), NOW + 2).unwrap();
    assert_eq!(ap.wallet, hello);
    assert_eq!(wp.app, app());
    (a.session().unwrap(), w.session().unwrap(), ap.confirmation_code, wp.confirmation_code)
}

#[test]
fn pair_settle_two_payees_and_answer() {
    let (a, w, ca, cw) = pair(true);
    assert_eq!(ca, cw);
    assert_eq!(a.info().unwrap().role, Role::App);
    assert_eq!(w.info().unwrap().role, Role::Wallet);
    let sent = a
        .request_payment(vec![
            PaymentSpec { address: orchard_ua(2), amount_zat: 150_000, label: None, transparent: false },
            PaymentSpec { address: orchard_sapling_ua(3), amount_zat: 250_000, label: None, transparent: false },
        ], 0)
        .unwrap();
    assert_eq!(a.info().unwrap().pending_requests, vec![sent.request_id.clone()]);
    assert!(w.poll_ids(4).unwrap().ids.contains(&sent.outgoing.id));
    let ev = w.receive(got(&sent.outgoing)).unwrap();
    let Event::PaymentRequest { request_id, payments, .. } = ev else { panic!("{ev:?}") };
    assert_eq!(request_id, sent.request_id);
    assert_eq!(payments.len(), 2);
    assert_eq!(payments[0].amount_zat, 150_000);
    assert_eq!(payments[1].amount_zat, 250_000);

    let result = PaymentResult {
        request_id: request_id.clone(),
        status: ResultStatus::Broadcast,
        txid: vec![0xab; 32],
        reason: String::new(),
    };
    let out = w.send_result(result.clone()).unwrap();
    let ev = a.receive(got(&out)).unwrap();
    assert_eq!(ev, Event::PaymentResult { result });
    assert!(a.info().unwrap().pending_requests.is_empty());
}

#[test]
fn every_status_crosses_the_boundary_with_its_txid_rule() {
    let (a, w, _, _) = pair(true);
    let ask = |b: u8| {
        let sent = a.request_payment(vec![PaymentSpec { address: orchard_ua(b), amount_zat: 1000, label: None, transparent: false }], 0).unwrap();
        let Event::PaymentRequest { request_id, .. } = w.receive(got(&sent.outgoing)).unwrap() else { panic!() };
        request_id
    };
    let res = |request_id: Vec<u8>, status, txid: u8, reason: &str| PaymentResult {
        request_id,
        status,
        txid: vec![txid; 32],
        reason: reason.into(),
    };
    for (i, (status, txid, reason)) in [
        (ResultStatus::Broadcast, 0xab, ""),
        (ResultStatus::Declined, 0, "no"),
        (ResultStatus::NotBuilt, 0, "insufficient funds"),
        (ResultStatus::BuiltUnsent, 0xcd, "broadcast timed out"),
        (ResultStatus::BuiltUnsent, 0, ""),
    ]
    .into_iter()
    .enumerate()
    {
        let r = res(ask(i as u8 + 1), status, txid, reason);
        let out = w.send_result(r.clone()).unwrap();
        assert_eq!(a.receive(got(&out)).unwrap(), Event::PaymentResult { result: r }, "{status:?}");
    }
    assert!(a.info().unwrap().pending_requests.is_empty());
    // nothing built carries no txid; a broadcast carries one
    for (status, txid, reason) in
        [(ResultStatus::Declined, 1, ""), (ResultStatus::NotBuilt, 1, ""), (ResultStatus::Broadcast, 0, "")]
    {
        let rid = ask(9);
        let e = w.send_result(res(rid.clone(), status, txid, reason)).unwrap_err();
        assert!(matches!(e, ConnectError::Malformed { .. }), "{status:?}: {e:?}");
        // the refusal left the request answerable
        w.send_result(res(rid, ResultStatus::BuiltUnsent, txid, reason)).unwrap();
    }
}

#[test]
fn persistence_round_trip_keeps_working() {
    let (a, w, ..) = pair(false);
    let a2 = Session::from_bytes(a.to_bytes().unwrap()).unwrap();
    let w2 = Session::from_bytes(w.to_bytes().unwrap()).unwrap();
    assert_eq!(a2.info().unwrap(), a.info().unwrap());
    let sent = a2.request_payment(vec![PaymentSpec { address: orchard_ua(4), amount_zat: 1, label: None, transparent: false }], 0).unwrap();
    assert!(matches!(w2.receive(got(&sent.outgoing)).unwrap(), Event::PaymentRequest { .. }));
    assert!(matches!(Session::from_bytes(SessionBytes { bytes: vec![1, 2, 3] }), Err(ConnectError::Malformed { .. })));
}

#[test]
fn rekey_and_revoke_cross_the_boundary() {
    let (a, w, ..) = pair(false);
    let offer = a.start_rekey(NOW).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(acc) } = w.receive(got(&offer)).unwrap() else { panic!() };
    assert_eq!(a.receive(got(&acc)).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    let rv = w.revoke().unwrap();
    assert!(w.info().unwrap().revoked);
    // the wallet holds its accept: the Revoke comes in epoch 0, behind the app's (§5.4)
    assert_eq!(a.receive(got(&rv)).unwrap(), Event::RevokeBehind);
    a.accept_revoke().unwrap();
    assert!(a.info().unwrap().revoked);
}

// ---- refusals: the case, a variant, and the honest input beside it

#[test]
fn multi_payee_refused_unless_declared() {
    let (a, ..) = pair(false);
    let two = vec![
        PaymentSpec { address: orchard_ua(2), amount_zat: 1, label: None, transparent: false },
        PaymentSpec { address: orchard_ua(3), amount_zat: 1, label: None, transparent: false },
    ];
    assert_eq!(a.request_payment(two, 0).unwrap_err(), ConnectError::MultiRecipientUnsupported);
    assert!(a.info().unwrap().pending_requests.is_empty());
    // honest: one payee to the same wallet passes
    a.request_payment(vec![PaymentSpec { address: orchard_ua(2), amount_zat: 1, label: None, transparent: false }], 0).unwrap();
}

#[test]
fn transparent_and_tex_refused_shielded_passes() {
    let (a, ..) = pair(true);
    for bad in [transparent(), tex()] {
        let e = a.request_payment(vec![PaymentSpec { address: bad, amount_zat: 1, label: None, transparent: false }], 0).unwrap_err();
        assert_eq!(e, ConnectError::NotShielded);
    }
    // a shielded payee alongside a transparent one: the whole request is refused
    let mixed = vec![
        PaymentSpec { address: orchard_ua(2), amount_zat: 1, label: None, transparent: false },
        PaymentSpec { address: transparent(), amount_zat: 1, label: None, transparent: false },
    ];
    assert_eq!(a.request_payment(mixed, 0).unwrap_err(), ConnectError::NotShielded);
    assert_eq!(
        single_payee_uri(PaymentSpec { address: transparent(), amount_zat: 1, label: None, transparent: false }, Network::Test).unwrap_err(),
        ConnectError::NotShielded
    );
    assert!(single_payee_uri(PaymentSpec { address: orchard_sapling_ua(1), amount_zat: 1, label: None, transparent: false }, Network::Test).is_ok());
}

/// §6.2 rule 1 (ZIP 219): a Sapling address and a UA whose only shielded
/// receiver is Sapling are refused, alone, beside an Orchard payee, and in
/// the QR fallback; a UA with Orchard and Sapling receivers passes.
#[test]
fn sapling_only_refused_orchard_and_sapling_passes() {
    let (a, w, ..) = pair(true);
    let sapling_ua = |b: u8| {
        let items = vec![Uitem::Data(Receiver::Sapling([b; 43])), Uitem::Data(Receiver::P2pkh([b; 20]))];
        unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&T)
    };
    for bad in [sapling(1), sapling_ua(1)] {
        let one = PaymentSpec { address: bad.clone(), amount_zat: 1, label: None, transparent: false };
        assert_eq!(a.request_payment(vec![one.clone()], 0).unwrap_err(), ConnectError::NotShielded, "{bad}");
        let o = PaymentSpec { address: orchard_ua(2), amount_zat: 1, label: None, transparent: false };
        assert_eq!(a.request_payment(vec![o, one.clone()], 0).unwrap_err(), ConnectError::NotShielded, "{bad}");
        assert_eq!(single_payee_uri(one, Network::Test).unwrap_err(), ConnectError::NotShielded, "{bad}");
        assert_eq!(check_payee(bad.clone(), Network::Test, true).unwrap_err(), ConnectError::NotShielded, "{bad}");
        assert_eq!(check_payee(bad, Network::Test, false).unwrap_err(), ConnectError::NotShielded);
    }
    assert!(a.info().unwrap().pending_requests.is_empty());
    let sent = a
        .request_payment(vec![
            PaymentSpec { address: orchard_ua(2), amount_zat: 1, label: None, transparent: false },
            PaymentSpec { address: orchard_sapling_ua(3), amount_zat: 2, label: None, transparent: false },
        ], 0)
        .unwrap();
    assert!(matches!(w.receive(got(&sent.outgoing)).unwrap(), Event::PaymentRequest { .. }));
}

/// §6.2 rule 1: a transparent payee the app allowed reaches the wallet marked,
/// beside a shielded one, and a TEX address is refused all the same.
#[test]
fn transparent_payee_allowed_by_the_app_passes_marked() {
    let (a, w, ..) = pair(true);
    let public = |address: String| PaymentSpec { address, amount_zat: 1, label: None, transparent: true };
    assert_eq!(a.request_payment(vec![public(tex())], 0).unwrap_err(), ConnectError::NotShielded);
    let sent = a.request_payment(vec![public(orchard_ua(2)), public(transparent())], 0).unwrap();
    let Event::PaymentRequest { payments, .. } = w.receive(got(&sent.outgoing)).unwrap() else { panic!() };
    assert_eq!(payments.iter().map(|p| p.transparent).collect::<Vec<_>>(), [false, true]);
    assert!(single_payee_uri(public(transparent()), Network::Test).is_ok());
    // check_payee stays shielded-only; check_any_payee marks what it takes
    assert_eq!(check_payee(transparent(), Network::Test, true).unwrap_err(), ConnectError::NotShielded);
    assert!(check_any_payee(transparent(), Network::Test, false).unwrap().transparent);
    assert!(!check_any_payee(orchard_ua(2), Network::Test, true).unwrap().transparent);
    assert_eq!(check_any_payee(orchard_ua(2), Network::Test, false).unwrap_err(), ConnectError::OrchardNeedsNu63);
    for bad in [tex(), sapling(1)] {
        assert_eq!(check_any_payee(bad, Network::Test, true).unwrap_err(), ConnectError::NotShielded);
    }
}

#[test]
fn orchard_payee_refused_unless_nu63_declared() {
    let (a, ..) = pair_with(wallet_caps(true, false));
    for bad in [orchard_ua(2), orchard_sapling_ua(3)] {
        let e = a.request_payment(vec![PaymentSpec { address: bad, amount_zat: 1, label: None, transparent: false }], 0).unwrap_err();
        assert_eq!(e, ConnectError::OrchardNeedsNu63);
    }
    // variant: the second of two payees; nothing is payable to this wallet
    let mixed = vec![
        PaymentSpec { address: orchard_sapling_ua(1), amount_zat: 1, label: None, transparent: false },
        PaymentSpec { address: orchard_ua(2), amount_zat: 1, label: None, transparent: false },
    ];
    assert_eq!(a.request_payment(mixed, 0).unwrap_err(), ConnectError::OrchardNeedsNu63);
    // rule 1 decides first: a Sapling payee is NotShielded here too
    let e = a.request_payment(vec![PaymentSpec { address: sapling(1), amount_zat: 1, label: None, transparent: false }], 0).unwrap_err();
    assert_eq!(e, ConnectError::NotShielded);
    assert!(a.info().unwrap().pending_requests.is_empty());

    // honest: a wallet that declared nu63 takes both Orchard forms
    let (a, w, ..) = pair_with(wallet_caps(false, true));
    for good in [orchard_ua(2), orchard_sapling_ua(3)] {
        let sent = a.request_payment(vec![PaymentSpec { address: good, amount_zat: 1, label: None, transparent: false }], 0).unwrap();
        assert!(matches!(w.receive(got(&sent.outgoing)).unwrap(), Event::PaymentRequest { .. }));
    }
}

#[test]
fn byte_lengths_checked_at_the_boundary() {
    let (a, w, ..) = pair(false);
    let sent = a.request_payment(vec![PaymentSpec { address: orchard_ua(2), amount_zat: 5, label: None, transparent: false }], 0).unwrap();
    // mailbox id: 15 and 17 bytes refused, 16 accepted
    for n in [0usize, 15, 17] {
        let e = w.receive(Fetched { id: vec![0; n], frame: sent.outgoing.frame.clone() }).unwrap_err();
        assert!(matches!(e, ConnectError::Malformed { ref detail } if detail.contains("mailbox id")), "{n}: {e:?}");
    }
    let Event::PaymentRequest { request_id, .. } = w.receive(got(&sent.outgoing)).unwrap() else {
        panic!()
    };
    // request id and txid lengths
    for (rid, txid, what) in [
        (vec![0u8; 15], vec![1u8; 32], "request id"),
        (request_id.clone(), vec![1u8; 31], "txid"),
        (request_id.clone(), vec![1u8; 33], "txid"),
    ] {
        let r = PaymentResult { request_id: rid, status: ResultStatus::Broadcast, txid, reason: String::new() };
        let e = w.send_result(r).unwrap_err();
        assert!(matches!(e, ConnectError::Malformed { ref detail } if detail.contains(what)), "{what}: {e:?}");
    }
    // a failed send leaves the request answerable
    let ok = PaymentResult { request_id, status: ResultStatus::Declined, txid: vec![0; 32], reason: "no".into() };
    w.send_result(ok).unwrap();
}

#[test]
fn expired_offer_refused_at_both_ends() {
    let a = AppPairing::new(route(), app(), NOW, 10).unwrap();
    let text = a.offer().unwrap().text;
    assert_eq!(a.offer().unwrap().expiry, NOW + 10);
    assert!(matches!(WalletPairing::from_offer_text(text.clone(), NOW + 11, wallet(false)), Err(ConnectError::Expired)));
    let w = WalletPairing::from_offer_text(text, NOW + 10, wallet(false)).unwrap();
    assert_eq!(w.offer().unwrap().expiry, NOW + 10, "the wallet reads the app's expiry");
    let m1 = w.on_msg0(got(&a.msg0()), NOW + 1).unwrap();
    assert!(matches!(a.on_msg1(got(&m1), NOW + 11), Err(ConnectError::Expired)));
    // the refusal left the pairing usable
    assert!(a.on_msg1(got(&m1), NOW + 10).is_ok());
}

#[test]
fn bad_inputs_refused_not_panicking() {
    assert!(matches!(AppPairing::new(route(), app(), NOW, 0), Err(ConnectError::State { .. })));
    assert!(matches!(AppPairing::new(route(), app(), NOW, 301), Err(ConnectError::State { .. })));
    assert!(AppPairing::new(route(), app(), NOW, 300).is_ok());
    // max_zat 0 is a view-only offer (ACCESS §3), over the money bound is refused
    let zero = AppHello { app_name: "x".into(), max_zat: 0, return_link: None };
    assert!(AppPairing::new(route(), zero, NOW, 60).is_ok());
    let over = AppHello { app_name: "x".into(), max_zat: 21_000_000 * 100_000_000 + 1, return_link: None };
    assert!(matches!(AppPairing::new(route(), over, NOW, 60), Err(ConnectError::Amount { .. })));
    assert!(WalletPairing::from_offer_text("zeconnect1:garbage".into(), NOW, wallet(false)).is_err());
    let (_, w, ..) = pair(false);
    assert_eq!(w.request_payment(vec![], 0).unwrap_err(), ConnectError::WrongDirection);
}

#[test]
fn relay_must_be_https() {
    for bad in ["r", "http://relay.invalid", ""] {
        let r = MailboxRoute { relay: bad.into(), ..route() };
        assert!(AppPairing::new(r, app(), NOW, 60).is_err(), "relay {bad}");
        let r = MailboxRoute { ohttp_relay: bad.into(), ..route() };
        assert!(AppPairing::new(r, app(), NOW, 60).is_err(), "ohttp_relay {bad}");
    }
    for n in [0, 31, 33] {
        let r = MailboxRoute { keys_hash: vec![5; n], ..route() };
        assert!(matches!(AppPairing::new(r, app(), NOW, 60), Err(ConnectError::Malformed { .. })), "keys_hash {n}");
    }
}

#[test]
fn ohttp_request_round_trip_and_refusals() {
    let g = zeconnect::ohttp::Gateway::from_seed(1, &[2u8; 32]).unwrap();
    let keys = g.keys().to_vec();
    let hash = ohttp_keys_hash(OhttpBytes { bytes: keys.clone() }).bytes;
    assert_eq!(hash.len(), 32);
    let id = vec![9u8; 16];
    let frame = vec![1u8; 4096];
    let req = OhttpRequest::new(MailboxCall { keys: keys.clone(), keys_hash: hash.clone(), op: MailboxOp::Put, id: id.clone(), frame: frame.clone() }).unwrap();
    assert_eq!(req.body().bytes.len(), zeconnect::ohttp::ENC_REQUEST_LEN);
    let (got, sealer) = g.open(&req.body().bytes).unwrap();
    let got = got.unwrap();
    assert_eq!((got.op, got.id.to_vec(), got.frame), (zeconnect::ohttp::Op::Put, id.clone(), frame.clone()));
    let resp = sealer.seal_mailbox(201, &[], &mut zeconnect::crypto::OsEntropy).unwrap();
    assert_eq!(req.open(OhttpBytes { bytes: resp.clone() }).unwrap(), MailboxAnswer { status: 201, body: vec![] });
    assert!(req.open(OhttpBytes { bytes: resp[..resp.len() - 1].to_vec() }).is_err());
    let mut t = resp.clone();
    t[50] ^= 1;
    assert!(matches!(req.open(OhttpBytes { bytes: t }), Err(ConnectError::Crypto)));
    // refusals
    let mut other = hash.clone();
    other[0] ^= 1;
    assert!(OhttpRequest::new(MailboxCall { keys: keys.clone(), keys_hash: other, op: MailboxOp::Get, id: id.clone(), frame: vec![] }).is_err(), "other hash");
    assert!(OhttpRequest::new(MailboxCall { keys: keys.clone(), keys_hash: hash[..31].to_vec(), op: MailboxOp::Get, id: id.clone(), frame: vec![] }).is_err());
    assert!(OhttpRequest::new(MailboxCall { keys: keys.clone(), keys_hash: hash.clone(), op: MailboxOp::Get, id: vec![9u8; 15], frame: vec![] }).is_err());
    assert!(OhttpRequest::new(MailboxCall { keys: keys.clone(), keys_hash: hash.clone(), op: MailboxOp::Put, id: id.clone(), frame: vec![] }).is_err());
    assert!(OhttpRequest::new(MailboxCall { keys: keys.clone(), keys_hash: hash.clone(), op: MailboxOp::Delete, id: id.clone(), frame }).is_err());
    assert!(OhttpRequest::new(MailboxCall { keys, keys_hash: hash, op: MailboxOp::Delete, id, frame: vec![] }).is_ok());
}

#[test]
fn handshake_frame_must_come_from_its_own_mailbox_id() {
    let a = AppPairing::new(route(), app(), NOW, 120).unwrap();
    let m0 = a.msg0();
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW, wallet(true)).unwrap();
    let ids = w.offer().unwrap();
    let wrong = |id: &Vec<u8>, frame: &Vec<u8>| Fetched { id: id.clone(), frame: frame.clone() };
    let refused = |r: Result<(), ConnectError>| matches!(r, Err(ConnectError::Malformed { .. }));

    // message 0 presented under message 2's id, a 15-byte id, an all-zero id
    assert!(refused(w.on_msg0(wrong(&ids.msg2_id, &m0.frame), NOW + 1).map(|_| ())));
    assert!(refused(w.on_msg0(wrong(&vec![0; 15], &m0.frame), NOW + 1).map(|_| ())));
    assert!(refused(w.on_msg0(wrong(&vec![0; 16], &m0.frame), NOW + 1).map(|_| ())));
    let m1 = w.on_msg0(got(&m0), NOW + 1).unwrap(); // honest: still accepted after refusals

    // message 1 under message 0's id
    assert!(refused(a.on_msg1(wrong(&m0.id, &m1.frame), NOW).map(|_| ())));
    let ap = a.on_msg1(got(&m1), NOW).unwrap();

    // message 2 under message 1's id
    assert!(refused(w.on_msg2(wrong(&m1.id, &ap.msg2.frame), NOW + 2).map(|_| ())));
    let wp = w.on_msg2(got(&ap.msg2), NOW + 2).unwrap();
    assert_eq!(wp.confirmation_code, ap.confirmation_code);
}

fn wallet_without_queries() -> WalletHello {
    WalletHello { queries: false, ..wallet(true) }
}

#[test]
fn request_status_query_crosses_the_boundary() {
    let (a, w, ..) = pair(true);
    // only a request this session sent (§6.4)
    assert_eq!(a.query_request_status(RequestId { request_id: vec![0x5a; 16] }).unwrap_err(), ConnectError::UnknownRequest);
    assert!(a.info().unwrap().pending_queries.is_empty());
    let sent = a.request_payment(vec![PaymentSpec { address: orchard_ua(1), amount_zat: 10, label: None, transparent: false }], 0).unwrap();
    w.receive(got(&sent.outgoing)).unwrap();
    // the same frame again, as a reader that crashed before its DELETE would feed it
    assert_eq!(w.receive(got(&sent.outgoing)).unwrap_err(), ConnectError::Crypto);
    assert_eq!(w.info().unwrap().pending_requests.len(), 1);
    let q = a.query_request_status(RequestId { request_id: sent.request_id.clone() }).unwrap();
    assert_eq!(a.info().unwrap().pending_queries, vec![q.query_id.clone()]);
    let Event::RequestStatusQuery { query_id, request_id } = w.receive(got(&q.outgoing)).unwrap() else { panic!() };
    assert_eq!((query_id.clone(), request_id.clone()), (q.query_id.clone(), sent.request_id.clone()));
    assert_eq!(w.info().unwrap().pending_queries, vec![query_id.clone()]);
    // Unknown for a request the wallet received is refused; in doubt it answers built, not sent
    let unknown = RequestStatusAnswer {
        query_id: query_id.clone(),
        request_id: request_id.clone(),
        state: RequestState::Unknown,
        txid: vec![0; 32],
        height: 0,
        swap: None,
    };
    assert!(matches!(w.answer_request_status(unknown.clone()), Err(ConnectError::State { .. })));
    let ans = RequestStatusAnswer { state: RequestState::Mined, txid: vec![0xab; 32], height: 3_000_000, ..unknown };
    let out = w.answer_request_status(ans.clone()).unwrap();
    assert_eq!(w.answer_request_status(ans.clone()).unwrap_err(), ConnectError::UnknownQuery);
    assert_eq!(a.receive(got(&out)).unwrap(), Event::RequestStatus { answer: ans });
    assert!(a.info().unwrap().pending_queries.is_empty());
    // byte lengths at the boundary
    assert!(matches!(a.query_request_status(RequestId { request_id: vec![0; 15] }), Err(ConnectError::Malformed { .. })));
}

#[test]
fn tx_status_query_crosses_the_boundary() {
    let (a, w, ..) = pair(true);
    let txids: Vec<Vec<u8>> = (1..=5u8).map(|b| vec![b; 32]).collect();
    let q = a.query_tx_status(TxIds { txids: txids.clone() }).unwrap();
    let Event::TxStatusQuery { query_id, txids: got_ids } = w.receive(got(&q.outgoing)).unwrap() else { panic!() };
    assert_eq!(got_ids, txids);
    let states = [TxState::Mined, TxState::Waiting, TxState::Expired, TxState::Absent, TxState::Unread];
    let entries: Vec<TxStatus> = txids
        .iter()
        .zip(states)
        .map(|(t, state)| TxStatus {
            txid: t.clone(),
            state,
            height: if state == TxState::Mined { 9 } else { 0 },
            received_zat: if state == TxState::Mined { 150_000 } else { 0 },
        })
        .collect();
    // an unread entry claiming zatoshi is refused
    let mut bad = entries.clone();
    bad[4].received_zat = 1;
    assert!(matches!(
        w.answer_tx_status(TxStatusAnswer { query_id: query_id.clone(), entries: bad }),
        Err(ConnectError::Malformed { .. })
    ));
    let ans = TxStatusAnswer { query_id, entries };
    let out = w.answer_tx_status(ans.clone()).unwrap();
    assert_eq!(a.receive(got(&out)).unwrap(), Event::TxStatus { answer: ans });
    // 91 txids, a 31-byte txid
    let many: Vec<Vec<u8>> = (0..91u8).map(|b| vec![b + 1; 32]).collect();
    assert!(matches!(a.query_tx_status(TxIds { txids: many }), Err(ConnectError::Malformed { .. })));
    assert!(matches!(a.query_tx_status(TxIds { txids: vec![vec![1; 31]] }), Err(ConnectError::Malformed { .. })));
    let ninety: Vec<Vec<u8>> = (0..90u8).map(|b| vec![b + 1; 32]).collect();
    assert!(a.query_tx_status(TxIds { txids: ninety }).is_ok());
}

#[test]
fn queries_refused_to_a_wallet_that_did_not_declare_them() {
    let (a, w, ..) = pair_with(wallet_without_queries());
    assert!(!a.info().unwrap().wallet.queries);
    assert_eq!(a.query_request_status(RequestId { request_id: vec![1; 16] }).unwrap_err(), ConnectError::QueriesUnsupported);
    assert_eq!(a.query_tx_status(TxIds { txids: vec![vec![1; 32]] }).unwrap_err(), ConnectError::QueriesUnsupported);
    // honest: payments still work
    let sent = a.request_payment(vec![PaymentSpec { address: orchard_ua(1), amount_zat: 10, label: None, transparent: false }], 0).unwrap();
    assert!(matches!(w.receive(got(&sent.outgoing)).unwrap(), Event::PaymentRequest { .. }));
}

#[test]
fn labels_cross_the_boundary_and_are_checked() {
    let (a, w, ..) = pair(true);
    let sent = a
        .request_payment(vec![
            PaymentSpec { address: orchard_ua(1), amount_zat: 10, label: Some("Zoë ✓".into()), transparent: false },
            PaymentSpec { address: orchard_sapling_ua(2), amount_zat: 20, label: None, transparent: false },
        ], 0)
        .unwrap();
    let Event::PaymentRequest { payments, .. } = w.receive(got(&sent.outgoing)).unwrap() else { panic!() };
    assert_eq!(payments[0].label.as_deref(), Some("Zoë ✓"));
    assert_eq!(payments[1].label, None);
    for bad in ["", "a\u{7}", "x\u{202E}y", &"l".repeat(97)] {
        let e = a.request_payment(vec![PaymentSpec { address: orchard_ua(1), amount_zat: 1, label: Some(bad.into()), transparent: false }], 0);
        assert!(matches!(e, Err(ConnectError::Label { .. })), "{bad:?}: {e:?}");
    }
    let e = single_payee_uri(PaymentSpec { address: orchard_ua(1), amount_zat: 1, label: Some("a\n".into()), transparent: false }, Network::Test);
    assert!(matches!(e, Err(ConnectError::Label { .. })));
}

#[test]
fn check_payee_is_exported() {
    assert_eq!(check_payee(orchard_sapling_ua(1), Network::Test, true).unwrap().address, orchard_sapling_ua(1));
    assert_eq!(check_payee(sapling(1), Network::Test, true).unwrap_err(), ConnectError::NotShielded);
    assert_eq!(check_payee(orchard_ua(2), Network::Test, true).unwrap().address, orchard_ua(2));
    assert_eq!(check_payee(orchard_ua(2), Network::Test, false).unwrap_err(), ConnectError::OrchardNeedsNu63);
    assert_eq!(check_payee(orchard_sapling_ua(3), Network::Test, false).unwrap_err(), ConnectError::OrchardNeedsNu63);
    assert_eq!(check_payee(transparent(), Network::Test, true).unwrap_err(), ConnectError::NotShielded);
    assert_eq!(check_payee(tex(), Network::Test, true).unwrap_err(), ConnectError::NotShielded);
    assert_eq!(check_payee(sapling(1), Network::Main, true).unwrap_err(), ConnectError::WrongNetwork);
    assert_eq!(check_payee(orchard_sapling_ua(1), Network::Main, true).unwrap_err(), ConnectError::WrongNetwork);
    assert_eq!(check_payee("garbage".into(), Network::Test, true).unwrap_err(), ConnectError::NotShielded);
    // the address returned is the encoding: lowercase, in the prefix it was given in
    let r2 = |rs: Vec<Receiver>| {
        unified::Address::try_from_items(Revision::R2, rs.into_iter().map(Uitem::Data).collect()).unwrap().encode(&T)
    };
    let zu = r2(vec![Receiver::Orchard([2; 43])]);
    let tu = r2(vec![Receiver::Orchard([2; 43]), Receiver::P2pkh([4; 20])]);
    assert!(zu.starts_with("zutest1") && tu.starts_with("tutest1"));
    for a in [orchard_ua(2), zu, tu] {
        for given in [a.clone(), a.to_uppercase(), format!(" {a}\n")] {
            assert_eq!(check_payee(given, Network::Test, true).unwrap().address, a);
        }
        let mixed = a.replacen("test1", "TEST1", 1);
        assert_eq!(check_payee(mixed, Network::Test, true).unwrap_err(), ConnectError::NotShielded);
    }
}

#[test]
fn check_swap_payment_is_exported() {
    let good = SwapPaymentSpec {
        zat: 1000,
        asset: "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
        recipient: "0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2".into(),
        label: "Ana".into(),
        expires: 0,
        owed: String::new(),
    };
    check_swap_payment(good.clone(), 1000).unwrap();
    check_swap_payment(SwapPaymentSpec { label: String::new(), ..good.clone() }, 1000).unwrap();
    // a stored request of either wallet: with an end time, past or to come, and without
    for expires in [1, NOW, u64::MAX] {
        check_swap_payment(SwapPaymentSpec { expires, ..good.clone() }, 1000).unwrap();
        assert!(check_swap_payment(SwapPaymentSpec { expires, zat: 1001, ..good.clone() }, 1000).is_err());
        check_swap_payment(SwapPaymentSpec { expires, owed: "2.5".into(), ..good.clone() }, 1000).unwrap();
        let e = check_swap_payment(SwapPaymentSpec { expires, owed: "2,5".into(), ..good.clone() }, 1000);
        assert_eq!(e.unwrap_err(), ConnectError::Swap { detail: "owed".into() });
    }
    for (what, bad) in [
        ("zero", SwapPaymentSpec { zat: 0, ..good.clone() }),
        ("past the limit", SwapPaymentSpec { zat: 1001, ..good.clone() }),
        ("asset", SwapPaymentSpec { asset: "USDC".into(), ..good.clone() }),
        ("long asset", SwapPaymentSpec { asset: format!("eip155:8453/erc20:0x{}", "a".repeat(200)), ..good.clone() }),
        ("recipient", SwapPaymentSpec { recipient: "has space".into(), ..good.clone() }),
        ("no recipient", SwapPaymentSpec { recipient: String::new(), ..good.clone() }),
        ("long recipient", SwapPaymentSpec { recipient: "a".repeat(1000), ..good.clone() }),
        ("label", SwapPaymentSpec { label: "two\nlines".into(), ..good.clone() }),
    ] {
        assert!(check_swap_payment(bad, 1000).is_err(), "{what}");
    }
}

/// §6.1 regtest: a regtest wallet pairs, the app learns `Regtest`, and a
/// request carries regtest addresses only.
#[test]
fn regtest_wallet_pairs_and_is_paid_on_regtest() {
    let r = NetworkType::Regtest;
    let r_orchard = unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([2; 43]))])
        .unwrap()
        .encode(&r);
    let r_both = unified::Address::try_from_items(
        Revision::R0,
        vec![Uitem::Data(Receiver::Sapling([3; 43])), Uitem::Data(Receiver::Orchard([3; 43]))],
    )
    .unwrap()
    .encode(&r);
    let r_sapling = ZcashAddress::from_sapling(r, [3; 43]).encode();
    let hello = WalletHello { network: Network::Regtest, ..wallet(true) };
    let (a, w, ..) = pair_with(hello);
    assert_eq!(a.info().unwrap().wallet.network, Network::Regtest);
    let sent = a
        .request_payment(vec![
            PaymentSpec { address: r_orchard.clone(), amount_zat: 10, label: None, transparent: false },
            PaymentSpec { address: r_both.clone(), amount_zat: 20, label: None, transparent: false },
        ], 0)
        .unwrap();
    let Event::PaymentRequest { payments, .. } = w.receive(got(&sent.outgoing)).unwrap() else { panic!() };
    assert_eq!(payments.iter().map(|p| p.address.clone()).collect::<Vec<_>>(), vec![r_orchard.clone(), r_both]);
    // a regtest Sapling payee is refused (§6.2 rule 1)
    let e = a.request_payment(vec![PaymentSpec { address: r_sapling.clone(), amount_zat: 1, label: None, transparent: false }], 0);
    assert_eq!(e.err(), Some(ConnectError::NotShielded));
    assert_eq!(check_payee(r_sapling, Network::Regtest, true).unwrap_err(), ConnectError::NotShielded);
    // a test-network payee is another network to a regtest wallet
    let e = a.request_payment(vec![PaymentSpec { address: orchard_ua(1), amount_zat: 1, label: None, transparent: false }], 0);
    assert_eq!(e.err(), Some(ConnectError::WrongNetwork));
    assert_eq!(check_payee(r_orchard.clone(), Network::Test, true).unwrap_err(), ConnectError::WrongNetwork);
    assert_eq!(check_payee(r_orchard.clone(), Network::Regtest, false).unwrap_err(), ConnectError::OrchardNeedsNu63);
    let r_tr = ZcashAddress::from_transparent_p2pkh(r, [7; 20]).encode();
    assert_eq!(check_payee(r_tr, Network::Regtest, true).unwrap_err(), ConnectError::NotShielded);
    assert!(single_payee_uri(PaymentSpec { address: r_orchard, amount_zat: 1, label: None, transparent: false }, Network::Regtest).is_ok());
}

// ---- max_payments (§6.1), request code (§6.2.1), re-sent rekey offer (§5.3)

fn payees(n: u8) -> Vec<PaymentSpec> {
    (1..=n).map(|b| PaymentSpec { address: orchard_sapling_ua(b), amount_zat: 1000, label: None, transparent: false }).collect()
}

#[test]
fn max_payments_crosses_the_boundary_and_is_enforced() {
    let hello = WalletHello { max_payments: 2, ..wallet(true) };
    let (a, w, ..) = pair_with(hello.clone());
    assert_eq!(a.info().unwrap().wallet.max_payments, 2);
    assert_eq!(w.info().unwrap().wallet.max_payments, 2);
    // original: 3 payees to a wallet that takes 2
    assert_eq!(a.request_payment(payees(3), 0).unwrap_err(), ConnectError::TooManyPayments { max: 2 });
    assert!(a.info().unwrap().pending_requests.is_empty());
    // honest: 2, then the remaining 1, as an app splits its payments
    for n in [2u8, 1] {
        let sent = a.request_payment(payees(n), 0).unwrap();
        let Event::PaymentRequest { payments, .. } = w.receive(got(&sent.outgoing)).unwrap() else { panic!() };
        assert_eq!(payments.len(), n as usize);
    }
    // restored session keeps the limit
    let back = Session::from_bytes(a.to_bytes().unwrap()).unwrap();
    assert_eq!(back.request_payment(payees(3), 0).unwrap_err(), ConnectError::TooManyPayments { max: 2 });
    // no declared limit: 3 pass
    let (a, ..) = pair(true);
    assert_eq!(a.info().unwrap().wallet.max_payments, 0);
    a.request_payment(payees(3), 0).unwrap();
}

#[test]
fn bad_max_payments_refused_when_the_wallet_reads_the_offer() {
    let a = AppPairing::new(route(), app(), NOW, 120).unwrap();
    let text = a.offer().unwrap().text;
    for bad in [WalletHello { max_payments: 1, ..wallet(true) }, WalletHello { max_payments: 5, ..wallet(false) }] {
        let r = WalletPairing::from_offer_text(text.clone(), NOW, bad.clone());
        assert!(matches!(r, Err(ConnectError::Malformed { .. })), "{bad:?}");
    }
    assert!(WalletPairing::from_offer_text(text, NOW, WalletHello { max_payments: 2, ..wallet(true) }).is_ok());
}

#[test]
fn request_code_is_the_same_on_both_sides() {
    let (a, w, ..) = pair(false);
    let sent = a.request_payment(payees(1), 0).unwrap();
    let rid = RequestId { request_id: sent.request_id.clone() };
    let code = a.request_code(rid.clone()).unwrap().code;
    assert_eq!(code.len(), 4);
    assert!(code.chars().all(|c| "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c)), "{code}");
    let Event::PaymentRequest { request_id, .. } = w.receive(got(&sent.outgoing)).unwrap() else { panic!() };
    assert_eq!(w.request_code(RequestId { request_id }).unwrap().code, code);
    assert!(matches!(a.request_code(RequestId { request_id: vec![1; 15] }), Err(ConnectError::Malformed { .. })));
    let _ = w.revoke().unwrap();
    assert_eq!(w.request_code(rid).unwrap_err(), ConnectError::Revoked);
}

#[test]
fn outstanding_offer_is_sent_again_after_fourteen_days() {
    let (a, w, ..) = pair(false);
    let resend = 14 * 24 * 3600;
    let _lost = a.start_rekey(NOW).unwrap();
    assert!(!a.rekey_due(NOW + resend - 1).unwrap());
    assert!(matches!(a.start_rekey(NOW + resend - 1), Err(ConnectError::State { .. })));
    assert!(a.rekey_due(NOW + resend).unwrap());
    let again = a.start_rekey(NOW + resend).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(acc) } = w.receive(got(&again)).unwrap() else { panic!() };
    assert_eq!(a.receive(got(&acc)).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
}

fn swap_spec() -> SwapPaymentSpec {
    SwapPaymentSpec {
        zat: 718_453,
        asset: "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
        recipient: "0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2".into(),
        label: "Ana".into(),
        expires: 0,
        owed: String::new(),
    }
}

/// SWAP §2 across the FFI: gated on `swaps`, the request arrives whole, the
/// result comes back, and its kind and fields are checked at the boundary.
#[test]
fn swap_payment_crosses_the_boundary() {
    // without the capability: refused before anything is sent
    let (a, _w, _, _) = pair(true);
    assert!(matches!(a.request_swap_payment(swap_spec()), Err(ConnectError::SwapsUnsupported)));
    let (a, w, _, _) = pair_with(WalletHello { swaps: true, ..wallet(true) });
    assert!(a.info().unwrap().wallet.swaps);
    // a bad field is refused at the boundary, not sent
    let bad = SwapPaymentSpec { asset: "US DC".into(), ..swap_spec() };
    assert!(matches!(a.request_swap_payment(bad), Err(ConnectError::Swap { .. })));
    let zero = SwapPaymentSpec { zat: 0, ..swap_spec() };
    assert!(matches!(a.request_swap_payment(zero), Err(ConnectError::Amount { .. })));
    let sent = a.request_swap_payment(swap_spec()).unwrap();
    let ev = w.receive(got(&sent.outgoing)).unwrap();
    assert_eq!(ev, Event::SwapPaymentRequest { request_id: sent.request_id.clone(), payment: swap_spec() });
    let result = SwapPaymentResult {
        request_id: sent.request_id.clone(),
        status: ResultStatus::Broadcast,
        txid: vec![9; 32],
        provider: "near-intents".into(),
        deposit_address: "t1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe".into(),
        deposit_memo: String::new(),
        reference: String::new(),
        reason: String::new(),
        quoted: String::new(),
    };
    // the wrong kind of result, and a broadcast with no provider, are refused
    let plain = PaymentResult {
        request_id: sent.request_id.clone(),
        status: ResultStatus::Broadcast,
        txid: vec![9; 32],
        reason: String::new(),
    };
    assert!(matches!(w.send_result(plain), Err(ConnectError::Malformed { .. })));
    let nameless = SwapPaymentResult { provider: String::new(), ..result.clone() };
    assert!(matches!(w.send_swap_result(nameless), Err(ConnectError::Swap { .. })));
    let short = SwapPaymentResult { txid: vec![9; 31], ..result.clone() };
    assert!(matches!(w.send_swap_result(short), Err(ConnectError::Malformed { .. })));
    let back = w.send_swap_result(result.clone()).unwrap();
    assert_eq!(a.receive(got(&back)).unwrap(), Event::SwapPaymentResult { result });
}

#[test]
fn an_error_reads_as_its_variant_and_fields() {
    assert_eq!(ConnectError::Swap { detail: "no chain".into() }.to_string(), r#"Swap { detail: "no chain" }"#);
    assert_eq!(ConnectError::TooManyPayments { max: 2 }.to_string(), "TooManyPayments { max: 2 }");
    assert_eq!(ConnectError::SwapsUnsupported.to_string(), "SwapsUnsupported");
}

/// The wallet's steps refuse an offer whose expiry has passed at the `now`
/// they are given, though it was scanned in time (CONNECT §2).
#[test]
fn wallet_steps_refuse_an_expired_offer() {
    let a = AppPairing::new(route(), app(), NOW, 120).unwrap();
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW + 1, wallet(false)).unwrap();
    assert!(matches!(w.on_msg0(got(&a.msg0()), NOW + 121), Err(ConnectError::Expired)));
    let m1 = w.on_msg0(got(&a.msg0()), NOW + 120).unwrap();
    let ap = a.on_msg1(got(&m1), NOW + 120).unwrap();
    assert!(matches!(w.on_msg2(got(&ap.msg2), NOW + 121), Err(ConnectError::Expired)));
    assert!(w.on_msg2(got(&ap.msg2), NOW + 120).is_ok());
}

#[test]
fn debug_output_names_no_secret() {
    let a = AppPairing::new(route(), app(), NOW, 120).unwrap();
    let offer = a.offer().unwrap();
    let shown = format!("{offer:?}");
    let body = offer.text.trim_start_matches("zeconnect1:");
    assert!(!shown.contains(body), "OfferInfo Debug shows the offer text: {shown}");
    assert!(shown.contains(&offer.expiry.to_string()), "{shown}");
    let (s, ..) = pair(false);
    let state = s.to_bytes().unwrap();
    let shown = format!("{state:?}");
    assert_eq!(shown, format!("SessionBytes({} bytes)", state.bytes.len()));
    let hex: String = state.bytes[7..39].iter().map(|b| format!("{b}")).collect::<Vec<_>>().join(", ");
    assert!(!shown.contains(&hex), "SessionBytes Debug shows the root key");
    let decision = SignInDecision { query_id: vec![1; 16], approved: true, seed: vec![0xab; 32], account: 3, now: NOW };
    let shown = format!("{decision:?}");
    assert_eq!(shown, "SignInDecision { approved: true, .. }");
    assert!(!shown.contains("171"), "SignInDecision Debug shows the seed");
}

/// `sent_request` answers across the boundary: true for a request the
/// session sent, pending or answered; false for one sealed by a state that
/// was not saved, and for one never sent (§3). A wallet and a request id of
/// another length are refused.
#[test]
fn sent_request_tells_a_sent_request_from_one_never_sent() {
    let (a, w, ..) = pair(false);
    let saved = a.to_bytes().unwrap();
    let pay = |s: &Session, b: u8| s.request_payment(vec![PaymentSpec { address: orchard_ua(b), amount_zat: 1000, label: None, transparent: false }], 0).unwrap();
    let unsaved = pay(&a, 1);
    let rid = |s: &RequestSent| RequestId { request_id: s.request_id.clone() };
    assert!(a.sent_request(rid(&unsaved)).unwrap(), "pending in the live state");
    let restored = Session::from_bytes(saved).unwrap();
    assert!(!restored.sent_request(rid(&unsaved)).unwrap(), "sealed from an unsaved state");
    assert!(!restored.sent_request(RequestId { request_id: vec![0x5a; 16] }).unwrap(), "never sent");
    let kept = pay(&restored, 2);
    assert!(restored.sent_request(rid(&kept)).unwrap(), "pending");
    let Event::PaymentRequest { request_id, .. } = w.receive(got(&kept.outgoing)).unwrap() else { panic!() };
    let out = w
        .send_result(PaymentResult { request_id, status: ResultStatus::Declined, txid: vec![0; 32], reason: String::new() })
        .unwrap();
    restored.receive(got(&out)).unwrap();
    assert!(restored.info().unwrap().pending_requests.is_empty());
    assert!(restored.sent_request(rid(&kept)).unwrap(), "answered and still known");
    assert!(matches!(w.sent_request(rid(&kept)), Err(ConnectError::WrongDirection)));
    assert!(matches!(restored.sent_request(RequestId { request_id: vec![0; 15] }), Err(ConnectError::Malformed { .. })));
}

// ------------------------------------------------------------ §2.2 handoff

const RETURN: &str = "https://my-app.example/zeconnect/return";

/// Pairs with the app asking for a return; returns both pairings and their results.
fn handoff_pair(bit5: bool, link: Option<&str>) -> (std::sync::Arc<AppPairing>, AppPaired, std::sync::Arc<WalletPairing>, WalletPaired) {
    let hello = WalletHello { handoff_return: bit5, ..wallet(true) };
    let ah = AppHello { return_link: link.map(String::from), ..app() };
    let a = AppPairing::new(route(), ah, NOW, 120).unwrap();
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW, hello).unwrap();
    let m1 = w.on_msg0(got(&a.msg0()), NOW).unwrap();
    let ap = a.on_msg1(got(&m1), NOW).unwrap();
    let wp = w.on_msg2(got(&ap.msg2), NOW).unwrap();
    (a, ap, w, wp)
}

#[test]
fn handoff_confirms_on_the_wallets_return() {
    let (a, ap, w, wp) = handoff_pair(true, Some(RETURN));
    assert!(ap.handoff && wp.handoff && ap.wallet.handoff_return);
    assert_eq!(wp.app.return_link.as_deref(), Some(RETURN));
    let ret = w.approve_handoff().unwrap();
    assert_eq!(ret.link, format!("{RETURN}#{}", ret.ret_text));
    assert_eq!(ret.ret_text.len(), 55);
    // honest: both the iOS link and the Android extra confirm
    assert!(a.confirm_handoff_link(ret.link.clone()).unwrap());
    assert!(a.confirm_handoff_extra(ret.ret_text.clone()).unwrap());
    // variants refused: another path, a query, the bare text as a link,
    // the link as an extra, one character changed, empty
    for bad in [
        format!("https://my-app.example/zeconnect/other#{}", ret.ret_text),
        format!("{RETURN}?x#{}", ret.ret_text),
        format!("{RETURN}/#{}", ret.ret_text),
        format!("{RETURN}#{}x", ret.ret_text),
        ret.ret_text.clone(),
        String::new(),
    ] {
        assert!(!a.confirm_handoff_link(bad.clone()).unwrap(), "{bad}");
    }
    assert!(!a.confirm_handoff_extra(ret.link.clone()).unwrap());
    let mut changed = ret.ret_text.clone();
    let c = changed.pop().unwrap();
    changed.push(if c == 'A' { 'B' } else { 'A' });
    assert!(!a.confirm_handoff_extra(changed).unwrap());
    // another session's return is refused
    let (_, _, w2, _) = handoff_pair(true, Some(RETURN));
    let other = w2.approve_handoff().unwrap();
    assert!(!a.confirm_handoff_link(other.link).unwrap());
    assert!(!a.confirm_handoff_extra(other.ret_text).unwrap());
}

#[test]
fn handoff_falls_back_to_the_code_without_both_sides() {
    for (bit5, link) in [(false, Some(RETURN)), (true, None), (false, None)] {
        let (a, ap, w, wp) = handoff_pair(bit5, link);
        assert!(!ap.handoff && !wp.handoff, "bit5 {bit5} link {link:?}");
        assert_eq!(ap.confirmation_code, wp.confirmation_code);
        assert_eq!(wp.app.return_link, None);
        assert!(matches!(w.approve_handoff(), Err(ConnectError::State { .. })));
        assert!(matches!(a.confirm_handoff_link(RETURN.into()), Err(ConnectError::State { .. })));
        assert!(matches!(a.confirm_handoff_extra(String::new()), Err(ConnectError::State { .. })));
    }
}

#[test]
fn handoff_methods_refuse_before_pairing_completes() {
    let a = AppPairing::new(route(), AppHello { return_link: Some(RETURN.into()), ..app() }, NOW, 120).unwrap();
    assert!(matches!(a.confirm_handoff_extra(String::new()), Err(ConnectError::State { .. })));
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW, WalletHello { handoff_return: true, ..wallet(true) }).unwrap();
    assert!(matches!(w.approve_handoff(), Err(ConnectError::State { .. })));
    // an invalid return_link is refused when the pairing is made
    assert!(AppPairing::new(route(), AppHello { return_link: Some("https://My-app.example/r".into()), ..app() }, NOW, 120).is_err());
}

#[test]
fn handoff_wakes_take_turns_through_the_links() {
    // honest: after message 0 the wallet wakes the app's return link; the app wakes the wallet's prefix
    let hello = WalletHello { handoff_return: true, ..wallet(true) };
    let a = AppPairing::new(route(), AppHello { return_link: Some(RETURN.into()), ..app() }, NOW, 120).unwrap();
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW, hello.clone()).unwrap();
    assert_eq!(w.wake_link().unwrap().link, None, "nothing to wake before message 0");
    let m1 = w.on_msg0(got(&a.msg0()), NOW).unwrap();
    let to_app = w.wake_link().unwrap().link.unwrap();
    assert_eq!(to_app, format!("{RETURN}#zeconnect1w"));
    assert_eq!(handoff_wake_link(RETURN.into()), to_app.clone());
    let ap = a.on_msg1(got(&m1), NOW).unwrap();
    let prefix = "https://wallet.example/zeconnect/pair";
    let to_wallet = handoff_wake_link(prefix.into());
    assert_eq!(to_wallet, format!("{prefix}#{}", wake_text()));
    assert_eq!(handoff_wake_link(prefix.into()), to_wallet.clone());
    w.on_msg2(got(&ap.msg2), NOW).unwrap();
    // a wake is not a return, and a return is not a wake
    assert!(!a.confirm_handoff_link(to_app.clone()).unwrap());
    let ret = w.approve_handoff().unwrap();
    assert_ne!(handoff_wake_link(RETURN.into()), ret.link);
    // variants: another link, a longer fragment, the bare text
    assert_ne!(handoff_wake_link(prefix.into()), to_app);
    assert_ne!(handoff_wake_link(RETURN.into()), format!("{RETURN}#zeconnect1wx"));
    assert_ne!(handoff_wake_link(RETURN.into()), wake_text());
    // no link (QR pairing) or a wallet without bit 5: nobody is woken
    for (bit5, link) in [(true, None), (false, Some(RETURN))] {
        let a = AppPairing::new(route(), AppHello { return_link: link.map(String::from), ..app() }, NOW, 120).unwrap();
        let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW, WalletHello { handoff_return: bit5, ..wallet(true) })
            .unwrap();
        w.on_msg0(got(&a.msg0()), NOW).unwrap();
        assert_eq!(w.wake_link().unwrap().link, None, "bit5 {bit5} link {link:?}");
    }
}

// ------------------------------------------------------------ access modules (ACCESS)

const ADDRESS: u32 = 1 << 0;
const SIGN_IN: u32 = 1 << 1;
const APP_HISTORY: u32 = 1 << 2;
const OFFERED: u32 = ADDRESS | SIGN_IN | APP_HISTORY;

fn access_wallet() -> WalletHello {
    WalletHello { access: true, ..wallet(true) }
}

fn grant(a: &Session, w: &Session, modules: u32) {
    let sent = a.request_access(modules).unwrap();
    let Event::AccessRequest { request_id, modules: asked } = w.receive(got(&sent.outgoing)).unwrap() else { panic!() };
    assert_eq!((request_id.clone(), asked), (sent.request_id.clone(), modules));
    let g = w
        .grant_access(AccessDecision { request_id: Some(request_id), supported: OFFERED, granted: modules, since: 0 })
        .unwrap();
    let Event::AccessGrant { grant } = a.receive(got(&g)).unwrap() else { panic!() };
    assert_eq!((grant.granted, grant.supported, grant.withdrawal), (modules, OFFERED, false));
    assert_eq!(a.info().unwrap().granted, modules);
}

#[test]
fn access_errors_and_caps_cross_the_boundary() {
    let (a, _, _, _) = pair(true);
    assert_eq!(a.request_access(ADDRESS).err(), Some(ConnectError::AccessUnsupported));
    let (a, w, _, _) = pair_with(access_wallet());
    assert!(a.info().unwrap().wallet.access);
    assert_eq!(
        a.query_address().err(),
        Some(ConnectError::Access { detail: "module not granted".into() })
    );
    // a grant naming a request never sent, a malformed request id
    let bad = AccessDecision { request_id: Some(vec![9; 16]), supported: OFFERED, granted: ADDRESS, since: 0 };
    assert_eq!(w.grant_access(bad).err(), Some(ConnectError::UnknownRequest));
    let short = AccessDecision { request_id: Some(vec![9; 15]), supported: OFFERED, granted: 0, since: 0 };
    assert!(matches!(w.grant_access(short), Err(ConnectError::Malformed { .. })));
    // legitimate: a withdrawal to nothing
    assert!(w.grant_access(AccessDecision { request_id: None, supported: OFFERED, granted: 0, since: 0 }).is_ok());
}

#[test]
fn every_module_crosses_the_boundary() {
    let (a, w, _, _) = pair_with(access_wallet());
    grant(&a, &w, OFFERED);
    // address
    let q = a.query_address().unwrap();
    assert!(matches!(w.receive(got(&q.outgoing)).unwrap(), Event::AddressQuery { .. }));
    assert!(matches!(
        w.answer_address(AddressAnswer { query_id: q.query_id.clone(), address: transparent() }),
        Err(ConnectError::NotShielded)
    ));
    let f = w.answer_address(AddressAnswer { query_id: q.query_id.clone(), address: orchard_ua(4) }).unwrap();
    assert_eq!(a.receive(got(&f)).unwrap(), Event::Address { answer: AddressAnswer { query_id: q.query_id, address: orchard_ua(4) } });
    // sign-in, two parts for ML-DSA-65
    let req = SignInRequest {
        query_id: vec![],
        origin: "https://shop.example".into(),
        nonce: vec![6; 32],
        issued_at: NOW,
        expires: NOW + 600,
        algs: vec![2, 1],
    };
    assert!(matches!(a.request_sign_in(SignInRequest { nonce: vec![6; 31], ..req.clone() }), Err(ConnectError::Malformed { .. })));
    let q = a.request_sign_in(req).unwrap();
    let Event::SignInRequest { request } = w.receive(got(&q.outgoing)).unwrap() else { panic!() };
    assert_eq!((request.query_id.clone(), request.origin.as_str()), (q.query_id.clone(), "https://shop.example"));
    let decision = SignInDecision { query_id: q.query_id.clone(), approved: true, seed: vec![7; 32], account: 0, now: NOW + 5 };
    let frames = w.answer_sign_in(decision).unwrap().frames;
    assert_eq!(frames.len(), 2);
    assert_eq!(a.receive(got(&frames[1])).unwrap(), Event::SignInPending { query_id: q.query_id.clone() });
    let Event::SignIn { outcome: SignInOutcome::Signed { alg, public_key, signature }, .. } = a.receive(got(&frames[0])).unwrap() else {
        panic!()
    };
    assert_eq!((alg, public_key.len(), signature.len()), (2, 1952, 3309));
    // history
    let q = a.query_history(0).unwrap();
    assert!(matches!(w.receive(got(&q.outgoing)).unwrap(), Event::HistoryQuery { cursor: 0, full: false, .. }));
    let entry = HistoryEntry { txid: vec![1; 32], state: HistoryState::Mined, height: 3_000_000, time: NOW, in_zat: 0, out_zat: 10 };
    let page = HistoryAnswer { query_id: q.query_id.clone(), read: true, since: 0, next: 0, entries: vec![entry.clone()] };
    let bad = HistoryAnswer { entries: vec![HistoryEntry { height: 0, ..entry }], ..page.clone() };
    assert!(matches!(w.answer_history(bad), Err(ConnectError::Access { .. })));
    let f = w.answer_history(page.clone()).unwrap();
    assert_eq!(a.receive(got(&f)).unwrap(), Event::History { answer: page });
    // the grant survives save and restore
    let back = Session::from_bytes(w.to_bytes().unwrap()).unwrap();
    assert_eq!(back.info().unwrap().granted, OFFERED);
}

#[test]
fn view_only_crosses_the_boundary() {
    let view = AppHello { max_zat: 0, ..app() };
    // refused by a wallet without viewOnly
    let a = AppPairing::new(route(), view.clone(), NOW, 120).unwrap();
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW + 1, access_wallet()).unwrap();
    let m1 = w.on_msg0(got(&a.msg0()), NOW + 1).unwrap();
    assert_eq!(a.on_msg1(got(&m1), NOW + 2).err(), Some(ConnectError::AccessUnsupported));
    // paired by one with it; no payment request crosses
    let hello = WalletHello { view_only: true, ..access_wallet() };
    let a = AppPairing::new(route(), view, NOW, 120).unwrap();
    let w = WalletPairing::from_offer_text(a.offer().unwrap().text, NOW + 1, hello).unwrap();
    let m1 = w.on_msg0(got(&a.msg0()), NOW + 1).unwrap();
    let ap = a.on_msg1(got(&m1), NOW + 2).unwrap();
    w.on_msg2(got(&ap.msg2), NOW + 2).unwrap();
    let (a, w) = (a.session().unwrap(), w.session().unwrap());
    assert!(a.info().unwrap().view_only && w.info().unwrap().view_only);
    let pay = vec![PaymentSpec { address: orchard_ua(2), amount_zat: 10, label: None, transparent: false }];
    assert_eq!(a.request_payment(pay, 0).err(), Some(ConnectError::Access { detail: "view-only session".into() }));
    grant(&a, &w, ADDRESS);
}

/// §6.7 across the FFI: `expires` crosses with both kinds of request, a
/// withdrawal reaches the wallet once per call, and the wallet's result ends
/// the request.
#[test]
fn expiry_and_withdrawal_cross_the_boundary() {
    let (a, w, _, _) = pair_with(WalletHello { lifecycle: true, swaps: true, ..wallet(true) });
    assert!(a.info().unwrap().wallet.lifecycle);
    let pay = || vec![PaymentSpec { address: orchard_ua(1), amount_zat: 10, label: None, transparent: false }];
    let zero = ConnectError::Malformed { detail: "expires".into() };
    assert_eq!(a.request_payment(pay(), 0).unwrap_err(), zero);
    assert_eq!(a.request_swap_payment(swap_spec()).unwrap_err(), zero);
    let sent = a.request_payment(pay(), NOW + 900).unwrap();
    let ev = w.receive(got(&sent.outgoing)).unwrap();
    assert!(matches!(ev, Event::PaymentRequest { expires, .. } if expires == NOW + 900));
    let swap = SwapPaymentSpec { expires: NOW + 60, ..swap_spec() };
    let swap_sent = a.request_swap_payment(swap.clone()).unwrap();
    let ev = w.receive(got(&swap_sent.outgoing)).unwrap();
    assert_eq!(ev, Event::SwapPaymentRequest { request_id: swap_sent.request_id.clone(), payment: swap });
    let rid = |id: &[u8]| RequestId { request_id: id.to_vec() };
    for (id, swap) in [(&sent.request_id, false), (&swap_sent.request_id, true), (&sent.request_id, false)] {
        let f = a.withdraw_request(rid(id)).unwrap();
        assert_eq!(w.receive(got(&f)).unwrap(), Event::RequestWithdrawn { request_id: id.clone(), swap });
    }
    assert_eq!(a.info().unwrap().pending_requests.len(), 2, "a withdrawal ends no request");
    let result = PaymentResult {
        request_id: sent.request_id.clone(),
        status: ResultStatus::NotBuilt,
        txid: vec![0; 32],
        reason: "withdrawn".into(),
    };
    let f = a.withdraw_request(rid(&sent.request_id)).unwrap();
    let out = w.send_result(result.clone()).unwrap();
    assert_eq!(w.receive(got(&f)).unwrap(), Event::Ignored);
    assert_eq!(a.receive(got(&out)).unwrap(), Event::PaymentResult { result });
    // answered, of another length, and from the wallet
    assert_eq!(a.withdraw_request(rid(&sent.request_id)).unwrap_err(), ConnectError::UnknownRequest);
    assert!(matches!(a.withdraw_request(rid(&[1; 15])), Err(ConnectError::Malformed { .. })));
    assert_eq!(w.withdraw_request(rid(&swap_sent.request_id)).unwrap_err(), ConnectError::WrongDirection);
}

/// To a wallet that did not declare `lifecycle`, an end time and a withdrawal
/// are refused and a request without one crosses.
#[test]
fn expiry_and_withdrawal_refused_unless_declared() {
    let (a, w, _, _) = pair_with(WalletHello { swaps: true, ..wallet(true) });
    assert!(!a.info().unwrap().wallet.lifecycle);
    let pay = || vec![PaymentSpec { address: orchard_ua(1), amount_zat: 10, label: None, transparent: false }];
    assert_eq!(a.request_payment(pay(), NOW + 900).unwrap_err(), ConnectError::LifecycleUnsupported);
    let swap = SwapPaymentSpec { expires: NOW + 60, ..swap_spec() };
    assert_eq!(a.request_swap_payment(swap).unwrap_err(), ConnectError::LifecycleUnsupported);
    let sent = a.request_payment(pay(), 0).unwrap();
    let ev = w.receive(got(&sent.outgoing)).unwrap();
    assert!(matches!(ev, Event::PaymentRequest { expires: 0, .. }));
    let id = RequestId { request_id: sent.request_id };
    assert_eq!(a.withdraw_request(id).unwrap_err(), ConnectError::LifecycleUnsupported);
}

/// Every field of the core's checked payment reaches the host, and the
/// core's new refusals keep their names.
#[test]
fn checked_payment_and_errors_map_whole() {
    let p = zeconnect::payment::CheckedPayment {
        address: "a".into(),
        amount_zat: 5,
        label: Some("l".into()),
        memo: Some("line one\nline two".into()),
        message: Some("m".into()),
        transparent: true,
    };
    let want = CheckedPayment {
        address: "a".into(),
        amount_zat: 5,
        label: Some("l".into()),
        memo: Some("line one\nline two".into()),
        message: Some("m".into()),
        transparent: true,
    };
    assert_eq!(CheckedPayment::from(p), want);
    assert_eq!(ConnectError::from(zeconnect::Error::Memo("not text")), ConnectError::Memo { detail: "not text".into() });
}

/// §6.7 across the FFI: the wallet confirms the pairing, a request reads as
/// waiting, and a lost swap result comes back in a status answer.
#[test]
fn confirmation_waiting_and_swap_details_cross_the_boundary() {
    let (a, w, _, _) = pair_with(WalletHello { lifecycle: true, swaps: true, ..wallet(true) });
    assert!(!a.info().unwrap().wallet_confirmed);
    assert_eq!(a.receive(got(&w.confirm_pairing().unwrap())).unwrap(), Event::PairingConfirmed);
    assert_eq!(a.receive(got(&w.confirm_pairing().unwrap())).unwrap(), Event::Ignored);
    assert!(a.info().unwrap().wallet_confirmed && !w.info().unwrap().wallet_confirmed);
    assert_eq!(a.confirm_pairing().unwrap_err(), ConnectError::WrongDirection);

    let swap = SwapPaymentSpec { expires: NOW + 60, owed: "10".into(), ..swap_spec() };
    let sent = a.request_swap_payment(swap.clone()).unwrap();
    let ev = w.receive(got(&sent.outgoing)).unwrap();
    assert_eq!(ev, Event::SwapPaymentRequest { request_id: sent.request_id.clone(), payment: swap });
    let ask = |state, txid: u8, height, swap| {
        let q = a.query_request_status(RequestId { request_id: sent.request_id.clone() }).unwrap();
        w.receive(got(&q.outgoing)).unwrap();
        let answer = RequestStatusAnswer {
            query_id: q.query_id,
            request_id: sent.request_id.clone(),
            state,
            txid: vec![txid; 32],
            height,
            swap,
        };
        let out = w.answer_request_status(answer.clone())?;
        assert_eq!(a.receive(got(&out)).unwrap(), Event::RequestStatus { answer });
        Ok(())
    };
    ask(RequestState::Waiting, 0, 0, None).unwrap();
    let details = SwapDetails {
        provider: "near-intents".into(),
        deposit_address: "t1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe".into(),
        deposit_memo: "m".into(),
        reference: "r".into(),
        quoted: "9.98".into(),
    };
    let _lost = w
        .send_swap_result(SwapPaymentResult {
            request_id: sent.request_id.clone(),
            status: ResultStatus::Broadcast,
            txid: vec![9; 32],
            provider: details.provider.clone(),
            deposit_address: details.deposit_address.clone(),
            deposit_memo: details.deposit_memo.clone(),
            reference: details.reference.clone(),
            reason: String::new(),
            quoted: details.quoted.clone(),
        })
        .unwrap();
    ask(RequestState::Mined, 9, 7, Some(details)).unwrap();
    ask(RequestState::Mined, 9, 7, None).unwrap();
    assert!(matches!(ask(RequestState::Waiting, 0, 0, None), Err(ConnectError::State { .. })));
    // `lifecycle` needs `queries`; without it there is no confirmation
    let bad = WalletHello { lifecycle: true, queries: false, ..wallet(true) };
    let app = AppPairing::new(route(), app(), NOW, 120).unwrap();
    let refused = WalletPairing::from_offer_text(app.offer().unwrap().text, NOW, bad)
        .and_then(|w| w.on_msg0(got(&app.msg0()), NOW));
    assert_eq!(refused.unwrap_err(), ConnectError::Malformed { detail: "lifecycle needs queries".into() });
    let (_, w, _, _) = pair_with(wallet(true));
    assert_eq!(w.confirm_pairing().unwrap_err(), ConnectError::LifecycleUnsupported);
}

/// §5.4 across the FFI, by the steps `Event::RevokeBehind` documents.
#[test]
fn a_revoke_behind_a_result_is_accepted_after_it() {
    let (a, w, _, _) = pair_with(WalletHello { lifecycle: true, ..wallet(true) });
    let pay = vec![PaymentSpec { address: orchard_ua(1), amount_zat: 10, label: None, transparent: false }];
    let sent = a.request_payment(pay, NOW + 900).unwrap();
    w.receive(got(&sent.outgoing)).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(got(&a.start_rekey(NOW).unwrap())).unwrap() else { panic!() };
    a.receive(got(&acc)).unwrap();
    let result =
        PaymentResult { request_id: sent.request_id, status: ResultStatus::Broadcast, txid: vec![9; 32], reason: String::new() };
    let out = w.send_result(result.clone()).unwrap();
    let rv = w.revoke().unwrap();
    let ids = a.poll_ids(1).unwrap();
    assert_eq!((&ids.current, &ids.previous, ids.stored.len()), (&vec![out.id.clone()], &vec![rv.id.clone()], 0));
    assert_eq!(ids.ids, [ids.current, ids.previous].concat());
    assert!(matches!(a.accept_revoke(), Err(ConnectError::State { .. })));
    assert_eq!(a.receive(got(&rv)).unwrap(), Event::RevokeBehind);
    assert!(!a.info().unwrap().revoked);
    assert_eq!(a.receive(got(&out)).unwrap(), Event::PaymentResult { result });
    a.accept_revoke().unwrap();
    assert!(a.info().unwrap().revoked && a.poll_ids(4).unwrap().ids.is_empty());
}
