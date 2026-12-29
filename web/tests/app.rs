//! The binding as a page calls it, against the core's wallet side in the
//! same memory: pairing, a request and its result, a status query, end
//! times and withdrawal, rekey, revoke, a saved session, mailbox sealing, the access modules and
//! view-only pairing (docs/ACCESS.md), and the binding's refusals.
//! Runs in a browser only (wasm-bindgen-test-runner); see web/README.md.
#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use wasm_bindgen::{JsError, JsValue};
use wasm_bindgen_test::wasm_bindgen_test as test;
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zeconnect::crypto::OsEntropy;
use zeconnect::handshake::WalletPairing;
use zeconnect::messages::*;
use zeconnect::session::Event as CoreEvent;
use zeconnect_web::*;

const NOW: u64 = 1_800_000_000;

fn message(e: JsError) -> String {
    js_sys::Error::from(JsValue::from(e)).message().into()
}

fn orchard(b: u8) -> String {
    unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([b; 43]))])
        .unwrap()
        .encode(&NetworkType::Test)
}

fn wallet_hello() -> WalletHello {
    WalletHello {
        wallet_name: "Example Wallet".into(),
        network: Network::Test,
        caps: CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES,
        max_payments: 0,
    }
}

fn offer() -> AppPairing {
    AppPairing::new("https://relay.example".into(), "https://ohttp.example".into(), &[5; 32], "Example App".into(), 50_000_000, NOW, 120)
        .unwrap()
}

/// Message 0 and 1 between the binding (app) and the core (wallet).
fn to_msg1(app: &AppPairing) -> (WalletPairing, zeconnect::Outgoing) {
    let mut wp = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW, wallet_hello()).unwrap();
    let m0 = app.msg0();
    assert_eq!(m0.id, wp.msg0_id());
    let m1 = wp.on_msg0(&m0.frame, NOW, &mut OsEntropy).unwrap();
    assert_eq!(m1.id.to_vec(), app.msg1_id());
    (wp, m1)
}

fn pair() -> (Session, zeconnect::session::Session, Paired) {
    pair_from(offer(), wallet_hello())
}

fn pair_from(mut app: AppPairing, hello: WalletHello) -> (Session, zeconnect::session::Session, Paired) {
    let mut wp = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW, hello).unwrap();
    let m1 = wp.on_msg0(&app.msg0().frame, NOW, &mut OsEntropy).unwrap();
    let paired = app.on_msg1(&m1.id, &m1.frame, NOW).unwrap();
    assert_eq!(paired.msg2.id, wp.msg2_id());
    let pw = wp.on_msg2(&paired.msg2.frame, NOW).unwrap();
    assert_eq!(pw.confirmation_code, paired.confirmation_code);
    (app.take_session().unwrap(), pw.session, paired)
}

fn wallet_receives(w: &mut zeconnect::session::Session, out: &Outgoing) -> CoreEvent {
    w.receive(&out.id.clone().try_into().unwrap(), &out.frame, &mut OsEntropy).unwrap()
}

fn app_receives(a: &mut Session, out: &zeconnect::Outgoing) -> Event {
    a.receive(&out.id, &out.frame).unwrap()
}

#[test]
fn pairing_reports_what_the_wallet_declared() {
    let (_, _, p) = pair();
    assert_eq!(p.wallet_name, "Example Wallet");
    assert_eq!(p.network, "test");
    assert!(p.multi_recipient && p.nu63 && p.queries);
    assert_eq!(p.max_payments, 0);
    assert_eq!(p.confirmation_code.len(), 6);
}

#[test]
fn message1_from_another_mailbox_id_is_refused_and_the_pairing_stays_usable() {
    let mut app = offer();
    let (_, m1) = to_msg1(&app);
    let mut other = m1.id;
    other[0] ^= 1;
    let e = message(app.on_msg1(&other, &m1.frame, NOW).err().unwrap());
    assert_eq!(e, "Malformed(\"frame from another mailbox id\")");
    assert_eq!(message(app.on_msg1(&m1.id[..15], &m1.frame, NOW).err().unwrap()), "Malformed(\"mailbox id must be 16 bytes\")");
    assert!(app.on_msg1(&m1.id, &m1.frame, NOW).is_ok());
}

#[test]
fn the_session_is_handed_out_once_and_only_after_pairing() {
    let mut app = offer();
    assert_eq!(message(app.take_session().err().unwrap()), "State(\"pairing not complete\")");
    let (_, m1) = to_msg1(&app);
    app.on_msg1(&m1.id, &m1.frame, NOW).unwrap();
    assert!(app.take_session().is_ok());
    assert!(app.take_session().is_err());
}

#[test]
fn an_offer_lifetime_out_of_range_and_a_short_keys_hash_are_refused() {
    let new = |hash: &[u8], ttl| AppPairing::new("https://relay.example".into(), "https://ohttp.example".into(), hash, "A".into(), 1, NOW, ttl);
    assert!(new(&[5; 32], 300).is_ok());
    assert_eq!(message(new(&[5; 32], 301).err().unwrap()), "State(\"offer lifetime must be 1..=300 s\")");
    assert_eq!(message(new(&[5; 31], 120).err().unwrap()), "Malformed(\"keys_hash must be 32 bytes\")");
}

#[test]
fn a_request_its_result_and_a_status_query() {
    let (mut a, mut w, _) = pair();
    let sent = a.request_payment(vec![Payee::new(orchard(1), 10_000, Some("Example".into()), None), Payee::new(orchard(2), 20_000, None, None)], None).unwrap();
    let request_id: [u8; 16] = sent.id.clone().try_into().unwrap();
    let CoreEvent::PaymentRequest { request_id: got, payments, .. } = wallet_receives(&mut w, &sent.outgoing) else {
        panic!("not a payment request")
    };
    assert_eq!(got, request_id);
    assert_eq!(payments.iter().map(|p| p.amount_zat).collect::<Vec<_>>(), vec![10_000, 20_000]);
    assert_eq!(a.request_code(&sent.id).unwrap(), w.request_code(&request_id).unwrap());

    let txid = [0x42; 32];
    let r = w.send_result(&PaymentResult { request_id, status: ResultStatus::Broadcast, txid, reason: String::new() }).unwrap();
    let ev = app_receives(&mut a, &r);
    assert_eq!(ev.kind, "paymentResult");
    assert_eq!(ev.request_id.as_deref(), Some(&request_id[..]));
    assert_eq!(ev.status.as_deref(), Some("broadcast"));
    assert_eq!(ev.txid.as_deref(), Some(&txid[..]));
    assert_eq!(ev.reason.as_deref(), Some(""));

    let q = a.query_request_status(&sent.id).unwrap();
    let CoreEvent::RequestStatusQuery(query) = wallet_receives(&mut w, &q.outgoing) else { panic!("not a query") };
    assert_eq!(query.query_id.to_vec(), q.id);
    let answer = RequestStatusAnswer { query_id: query.query_id, request_id, state: RequestState::Mined, txid, height: 3_000_000, swap: None };
    let ev = app_receives(&mut a, &w.answer_request_status(&answer).unwrap());
    assert_eq!(ev.kind, "requestStatus");
    assert_eq!(ev.query_id, Some(q.id));
    assert_eq!(ev.status.as_deref(), Some("mined"));
    assert_eq!(ev.height, Some(3_000_000));
    assert_eq!(ev.txid.as_deref(), Some(&txid[..]));
}

#[test]
fn a_declined_request_reads_declined_with_its_reason() {
    let (mut a, mut w, _) = pair();
    let sent = a.request_payment(vec![Payee::new(orchard(1), 10_000, None, None)], None).unwrap();
    let request_id: [u8; 16] = sent.id.clone().try_into().unwrap();
    wallet_receives(&mut w, &sent.outgoing);
    let r = w.send_result(&PaymentResult { request_id, status: ResultStatus::Declined, txid: [0; 32], reason: "No".into() }).unwrap();
    let ev = app_receives(&mut a, &r);
    assert_eq!((ev.status.as_deref(), ev.reason.as_deref()), (Some("declined"), Some("No")));
}

#[test]
fn a_transparent_payee_needs_the_page_to_allow_it() {
    let (mut a, mut w, _) = pair();
    let t = ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [7; 20]).encode();
    assert_eq!(message(a.request_payment(vec![Payee::new(t.clone(), 10_000, None, None)], None).err().unwrap()), "NotShielded");
    let sent = a.request_payment(vec![Payee::new(t.clone(), 10_000, None, Some(true))], None).unwrap();
    let CoreEvent::PaymentRequest { payments, .. } = wallet_receives(&mut w, &sent.outgoing) else { panic!("refused") };
    assert_eq!((payments[0].address.as_str(), payments[0].transparent), (t.as_str(), true));
    assert!(a.request_payment(vec![Payee::new(orchard(1), 10_000, None, None)], None).is_ok());
}

#[test]
fn a_saved_session_restores_and_reads_the_next_frame() {
    let (mut a, mut w, _) = pair();
    let sent = a.request_payment(vec![Payee::new(orchard(1), 10_000, None, None)], None).unwrap();
    let saved = a.to_bytes().unwrap();
    let request_id: [u8; 16] = sent.id.clone().try_into().unwrap();
    wallet_receives(&mut w, &sent.outgoing);
    let r = w.send_result(&PaymentResult { request_id, status: ResultStatus::Broadcast, txid: [1; 32], reason: String::new() }).unwrap();
    let mut restored = Session::from_bytes(&saved).unwrap();
    assert!(restored.poll_ids(4).iter().any(|id| id.to_vec() == r.id));
    assert_eq!(app_receives(&mut restored, &r).status.as_deref(), Some("broadcast"));
    assert!(Session::from_bytes(&saved[1..]).is_err());
}

#[test]
fn rekey_and_revoke() {
    let (mut a, mut w, _) = pair();
    let offer = a.start_rekey(NOW).unwrap();
    let CoreEvent::Rekeyed { epoch, reply: Some(accept) } = wallet_receives(&mut w, &offer) else { panic!("no accept") };
    let ev = app_receives(&mut a, &accept);
    assert_eq!((ev.kind.as_str(), ev.epoch, ev.reply.is_none()), ("rekeyed", Some(epoch), true));
    let bye = a.revoke().unwrap();
    assert!(matches!(wallet_receives(&mut w, &bye), CoreEvent::Revoked));
    assert!(a.request_payment(vec![Payee::new(orchard(1), 10_000, None, None)], None).is_err());
}

#[test]
fn mailbox_operations_seal_for_the_gateway_and_open_its_answer() {
    let g = zeconnect::ohttp::Gateway::from_seed(7, &[9; 32]).unwrap();
    let hash = ohttp_keys_hash(g.keys());
    let id = [0xab; 16];
    let frame = vec![0x5a; 4096];
    for (op, body) in [("put", &frame[..]), ("get", &[][..]), ("delete", &[][..])] {
        let req = OhttpRequest::new(g.keys(), &hash, op, &id, body).unwrap();
        let (got, sealer) = g.open(&req.body()).unwrap();
        let got = got.unwrap();
        assert_eq!((got.id, got.frame.as_slice()), (id, body));
        let answer = req.open(&sealer.seal_mailbox(200, &frame, &mut OsEntropy).unwrap()).unwrap();
        assert_eq!((answer.status, answer.body.len()), (200, 4096));
    }
    let mut other = hash.clone();
    other[0] ^= 1;
    assert!(OhttpRequest::new(g.keys(), &other, "get", &id, &[]).is_err());
    assert_eq!(message(OhttpRequest::new(g.keys(), &hash, "post", &id, &[]).err().unwrap()), "Malformed(\"op must be put, get or delete\")");
    assert!(OhttpRequest::new(g.keys(), &hash, "put", &id, &frame[1..]).is_err());
}

// ------------------------------------------------------- lifecycle (§6.7)

fn lifecycle_pair() -> (Session, zeconnect::session::Session) {
    let (a, w, p) = pair_from(offer(), WalletHello { caps: wallet_hello().caps | CAP_LIFECYCLE, ..wallet_hello() });
    assert!(p.lifecycle && a.lifecycle());
    (a, w)
}

#[test]
fn the_page_learns_that_the_wallet_confirmed() {
    let (mut a, mut w) = lifecycle_pair();
    assert!(!a.wallet_confirmed());
    assert_eq!(app_receives(&mut a, &w.confirm_pairing().unwrap()).kind, "pairingConfirmed");
    assert_eq!(app_receives(&mut a, &w.confirm_pairing().unwrap()).kind, "ignored");
    assert!(a.wallet_confirmed());
    let restored = Session::from_bytes(&a.to_bytes().unwrap()).unwrap();
    assert!(restored.wallet_confirmed() && restored.lifecycle());
    let (a, _, p) = pair();
    assert!(!p.lifecycle && !a.lifecycle());
}

#[test]
fn a_request_carries_its_end_waits_and_is_withdrawn() {
    let (mut a, mut w) = lifecycle_pair();
    let payees = || vec![Payee::new(orchard(1), 10_000, None, None)];
    for none in [None, Some(0)] {
        assert_eq!(message(a.request_payment(payees(), none).err().unwrap()), "Malformed(\"expires\")");
    }
    let sent = a.request_payment(payees(), Some(NOW + 900)).unwrap();
    let request_id: [u8; 16] = sent.id.clone().try_into().unwrap();
    let CoreEvent::PaymentRequest { expires, .. } = wallet_receives(&mut w, &sent.outgoing) else { panic!() };
    assert_eq!(expires, NOW + 900);
    let q = a.query_request_status(&sent.id).unwrap();
    wallet_receives(&mut w, &q.outgoing);
    let query_id = q.id.try_into().unwrap();
    let answer = RequestStatusAnswer { query_id, request_id, state: RequestState::Waiting, txid: [0; 32], height: 0, swap: None };
    let ev = app_receives(&mut a, &w.answer_request_status(&answer).unwrap());
    assert_eq!((ev.kind.as_str(), ev.status.as_deref()), ("requestStatus", Some("waiting")));
    for _ in 0..2 {
        let f = a.withdraw_request(&sent.id).unwrap();
        assert_eq!(wallet_receives(&mut w, &f), CoreEvent::RequestWithdrawn { request_id, swap: false });
    }
    let r = PaymentResult { request_id, status: ResultStatus::NotBuilt, txid: [0; 32], reason: "withdrawn".into() };
    assert_eq!(app_receives(&mut a, &w.send_result(&r).unwrap()).status.as_deref(), Some("notBuilt"));
    // answered, and a short id
    assert_eq!(message(a.withdraw_request(&sent.id).err().unwrap()), "UnknownRequest");
    assert_eq!(message(a.withdraw_request(&[1; 15]).err().unwrap()), "Malformed(\"request id must be 16 bytes\")");
    // to a wallet without `lifecycle`
    let (mut a, _, _) = pair();
    assert_eq!(message(a.request_payment(payees(), Some(NOW + 900)).err().unwrap()), "LifecycleUnsupported");
    let sent = a.request_payment(payees(), None).unwrap();
    assert_eq!(message(a.withdraw_request(&sent.id).err().unwrap()), "LifecycleUnsupported");
}

#[test]
fn a_revoke_behind_a_result_waits_for_it() {
    let (mut a, mut w) = lifecycle_pair();
    let sent = a.request_payment(vec![Payee::new(orchard(1), 10_000, None, None)], Some(NOW + 900)).unwrap();
    wallet_receives(&mut w, &sent.outgoing);
    let offer = a.start_rekey(NOW).unwrap();
    let CoreEvent::Rekeyed { reply: Some(accept), .. } = wallet_receives(&mut w, &offer) else { panic!("no accept") };
    app_receives(&mut a, &accept);
    let request_id = sent.id.try_into().unwrap();
    let r = PaymentResult { request_id, status: ResultStatus::Broadcast, txid: [1; 32], reason: String::new() };
    let result = w.send_result(&r).unwrap();
    let revoke = w.revoke().unwrap();
    let ids = a.poll_lists(1);
    assert_eq!((ids.current[0].to_vec(), ids.previous[0].to_vec()), (result.id.to_vec(), revoke.id.to_vec()));
    assert_eq!((ids.current.len(), ids.previous.len(), ids.stored.len()), (1, 1, 0));
    assert_eq!(message(a.accept_revoke().err().unwrap()), "State(\"no unread revoke\")");
    assert_eq!(app_receives(&mut a, &revoke).kind, "revokeBehind");
    assert!(!a.is_revoked());
    assert_eq!(message(a.revoke().err().unwrap()), "State(\"the peer revoked\")");
    assert_eq!(app_receives(&mut a, &result).status.as_deref(), Some("broadcast"));
    a.accept_revoke().unwrap();
    assert!(a.is_revoked() && a.poll_ids(4).is_empty());
}

// ------------------------------------------------------------ access modules (ACCESS)

fn access_hello() -> WalletHello {
    WalletHello { caps: wallet_hello().caps | CAP_ACCESS | CAP_VIEW_ONLY, ..wallet_hello() }
}

fn view_offer() -> AppPairing {
    AppPairing::new("https://relay.example".into(), "https://ohttp.example".into(), &[5; 32], "Example Explorer".into(), 0, NOW, 120)
        .unwrap()
}

/// The page asks for `modules`; the wallet grants all of them.
fn grant(a: &mut Session, w: &mut zeconnect::session::Session, modules: u32) {
    use zeconnect::access::Modules;
    let sent = a.request_access(modules).unwrap();
    let CoreEvent::AccessRequest(req) = wallet_receives(w, &sent.outgoing) else { panic!("not an access request") };
    let supported = Modules::ADDRESS.union(Modules::SIGN_IN).union(Modules::APP_HISTORY);
    let g = w.grant_access(Some(req.request_id), supported, req.modules, 0).unwrap();
    let ev = app_receives(a, &g);
    assert_eq!(ev.kind, "accessGrant");
    assert_eq!((ev.modules, ev.supported, ev.since), (Some(modules), Some(supported.bits()), Some(0)));
    assert_eq!(a.granted_modules(), modules);
}

#[test]
fn a_view_only_page_pairs_and_reads_address_history_and_sign_in() {
    let (mut a, mut w, p) = pair_from(view_offer(), access_hello());
    assert!(p.access && p.view_only && a.view_only());
    assert!(message(a.request_payment(vec![Payee::new(orchard(1), 10, None, None)], None).err().unwrap()).contains("view-only session"));
    assert!(message(a.query_address().err().unwrap()).contains("module not granted"));
    grant(&mut a, &mut w, 1 | 2 | 4);
    // address
    let q = a.query_address().unwrap();
    let CoreEvent::AddressQuery(aq) = wallet_receives(&mut w, &q.outgoing) else { panic!() };
    let ev = app_receives(&mut a, &w.answer_address(aq.query_id, &orchard(3)).unwrap());
    assert_eq!((ev.kind.as_str(), ev.address.as_deref(), ev.query_id), ("address", Some(&orchard(3)[..]), Some(q.id)));
    // history
    let q = a.query_history(0).unwrap();
    let CoreEvent::HistoryQuery { query, .. } = wallet_receives(&mut w, &q.outgoing) else { panic!() };
    let entry = zeconnect::access::HistoryEntry {
        txid: [1; 32],
        state: zeconnect::access::HistoryState::Mined,
        height: 3_000_000,
        time: NOW,
        in_zat: 7,
        out_zat: 0,
    };
    let page = zeconnect::access::HistoryAnswer { query_id: query.query_id, read: true, since: 0, next: 0, entries: vec![entry] };
    let ev = app_receives(&mut a, &w.answer_history(&page).unwrap());
    assert_eq!((ev.kind.as_str(), ev.read, ev.next), ("history", Some(true), Some(0)));
    let e = &ev.entries.unwrap()[0];
    assert_eq!((e.state.as_str(), e.height, e.in_zat), ("mined", 3_000_000, 7));
    // sign-in, ML-DSA-44 in one part
    let q = a.request_sign_in("https://explorer.example".into(), &[6; 32], NOW, NOW + 600, vec![1]).unwrap();
    let CoreEvent::SignInRequest(req) = wallet_receives(&mut w, &q.outgoing) else { panic!() };
    let frames = w.answer_sign_in(req.query_id, true, &[7; 32], 0, NOW, [2; 32]).unwrap();
    assert_eq!(frames.len(), 1);
    let ev = app_receives(&mut a, &frames[0]);
    assert_eq!((ev.kind.as_str(), ev.status.as_deref(), ev.alg), ("signIn", Some("signed"), Some(1)));
    assert_eq!((ev.public_key.unwrap().len(), ev.signature.unwrap().len()), (1312, 2420));
    // a short nonce is refused
    assert!(message(a.request_sign_in("https://explorer.example".into(), &[6; 31], NOW, NOW + 600, vec![1]).err().unwrap()).contains("nonce"));
}

#[test]
fn a_view_only_offer_is_not_completed_by_a_wallet_without_view_only() {
    let mut app = view_offer();
    let (_, m1) = to_msg1(&app);
    assert!(message(app.on_msg1(&m1.id, &m1.frame, NOW).err().unwrap()).contains("AccessUnsupported"));
    // a paying page pairs the same wallet, which says it takes access
    let (mut a, _, p) = pair_from(offer(), access_hello());
    assert!(!a.view_only() && p.access);
    assert!(a.request_payment(vec![Payee::new(orchard(1), 10, None, None)], None).is_ok());
}
