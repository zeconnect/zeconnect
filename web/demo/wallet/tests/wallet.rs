//! The demo wallet as the table calls it, against the core's app side in
//! the same memory: pairing, a request to three payees and its answer
//! (approved and declined), status queries, the access modules, view-only
//! pairing, withdrawal and revoke, the demo payees, the QR code, and
//! refusals.
//! Runs in a browser only (wasm-bindgen-test-runner).
#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use wasm_bindgen::{JsError, JsValue};
use wasm_bindgen_test::wasm_bindgen_test as test;
use zeconnect::access::{CanPay, Modules, SignInOutcome, check_session_address};
use zeconnect::crypto::OsEntropy;
use zeconnect::handshake::AppPairing;
use zeconnect::messages::{AppHello, Network, RequestState, ResultStatus};
use zeconnect::offer::Route;
use zeconnect::payment::{PaymentSpec, check_payee};
use zeconnect::session::{Event, Session};
use zeconnect_demo_wallet::*;

const NOW: u64 = 1_800_000_000;
const MAX_ZAT: u64 = 50_000_000;

fn message(e: JsError) -> String {
    js_sys::Error::from(JsValue::from(e)).message().into()
}

fn app() -> (AppPairing, zeconnect::Outgoing) {
    app_with(MAX_ZAT)
}

fn app_with(max_zat: u64) -> (AppPairing, zeconnect::Outgoing) {
    let route = Route {
        relay: "https://mailbox.example".into(),
        ohttp_relay: "https://relay.example/".into(),
        keys_hash: [7; 32],
    };
    let hello = AppHello { app_name: "The table".into(), max_zat, return_link: None };
    AppPairing::new(&route, hello, NOW, 300, &mut OsEntropy).unwrap()
}

/// Pairs the core's app side with the demo wallet; returns both sessions
/// and the two confirmation codes.
fn paired(name: &str) -> (Session, WalletSession, String, String) {
    paired_with(name, MAX_ZAT)
}

fn paired_with(name: &str, max_zat: u64) -> (Session, WalletSession, String, String) {
    let (mut a, m0) = app_with(max_zat);
    let mut w = WalletPairing::new(&a.offer_text().unwrap(), NOW, name.into()).unwrap();
    assert_eq!(w.app_name(), "The table");
    assert_eq!(w.msg0_id(), m0.id.to_vec());
    let r = w.route();
    assert_eq!(
        (r.relay.as_str(), r.ohttp_relay.as_str(), r.keys_hash),
        ("https://mailbox.example", "https://relay.example/", vec![7; 32])
    );
    let m1 = w.on_msg0(&m0.frame, NOW).unwrap();
    assert_eq!(m1.id, a.msg1_id().to_vec());
    let (p, m2) = a.on_msg1(&m1.frame, NOW, &mut OsEntropy).unwrap();
    assert_eq!(p.peer_hello.wallet_name, name);
    assert_eq!(p.peer_hello.network, Network::Test);
    assert!(p.peer_hello.multi_recipient() && p.peer_hello.nu63());
    assert_eq!(w.msg2_id(), m2.id.to_vec());
    let code = w.on_msg2(&m2.frame, NOW).unwrap();
    (p.session, w.take_session().unwrap(), p.confirmation_code, code)
}

fn bill() -> Vec<PaymentSpec> {
    [("Kitchen", 1, 12_000_000), ("Waiter tip", 2, 2_000_000), ("Street band", 3, 1_000_000)]
        .into_iter()
        .map(|(l, t, z)| PaymentSpec { address: demo_address(t), amount_zat: z, label: Some(l.into()) })
        .collect()
}

/// The app side's event for a frame the wallet sent.
fn to_app(a: &mut Session, out: &Outgoing) -> Event {
    let id: [u8; 16] = out.id.clone().try_into().unwrap();
    a.receive(&id, &out.frame, &mut OsEntropy).unwrap()
}

#[test]
fn both_sides_show_the_same_code() {
    let (_, _, app_code, wallet_code) = paired("Josh");
    assert_eq!(app_code, wallet_code);
    assert_eq!(wallet_code.len(), 6);
}

#[test]
fn an_approved_request_is_answered_not_built_with_the_demo_reason() {
    let (mut a, mut w, _, _) = paired("Tony");
    let (request_id, out) = a.request_payment(&bill(), &mut OsEntropy).unwrap();
    let ev = w.receive(&out.id, &out.frame).unwrap();
    assert_eq!(ev.kind, "paymentRequest");
    assert_eq!(ev.request_id.as_deref(), Some(&request_id[..]));
    let got: Vec<_> = ev.payments.unwrap().into_iter().map(|p| (p.label.unwrap(), p.amount_zat)).collect();
    let want = [("Kitchen", 12_000_000), ("Waiter tip", 2_000_000), ("Street band", 1_000_000)];
    assert_eq!(got, want.map(|(l, z)| (l.to_owned(), z)));
    assert_eq!(w.request_code(&request_id).unwrap(), a.request_code(&request_id).unwrap());
    let Event::PaymentResult(r) = to_app(&mut a, &w.send_result(&request_id, true).unwrap()) else {
        panic!("not a payment result")
    };
    assert_eq!((r.request_id, r.status, r.txid), (request_id, ResultStatus::NotBuilt, [0; 32]));
    assert_eq!(r.reason, DEMO_REASON);
}

#[test]
fn a_declined_request_is_answered_declined() {
    let (mut a, mut w, _, _) = paired("Nik");
    let (request_id, out) = a.request_payment(&bill(), &mut OsEntropy).unwrap();
    w.receive(&out.id, &out.frame).unwrap();
    let Event::PaymentResult(r) = to_app(&mut a, &w.send_result(&request_id, false).unwrap()) else {
        panic!("not a payment result")
    };
    assert_eq!((r.status, r.reason.as_str()), (ResultStatus::Declined, ""));
}

#[test]
fn a_request_is_answered_once_and_only_when_received() {
    let (mut a, mut w, _, _) = paired("Kamal");
    let (request_id, out) = a.request_payment(&bill(), &mut OsEntropy).unwrap();
    assert!(message(w.send_result(&request_id, true).err().unwrap()).contains("UnknownRequest"), "before receipt");
    w.receive(&out.id, &out.frame).unwrap();
    w.send_result(&request_id, true).unwrap();
    assert!(message(w.send_result(&request_id, true).err().unwrap()).contains("UnknownRequest"), "a second answer");
    assert!(message(w.send_result(&[9; 16], false).err().unwrap()).contains("UnknownRequest"), "another id");
    assert!(message(w.send_result(&[9; 15], true).err().unwrap()).contains("request id must be 16 bytes"));
}

#[test]
fn demo_payees_are_testnet_sapling_with_distinct_receivers() {
    let a: Vec<_> = (1..=3).map(demo_address).collect();
    for addr in &a {
        assert!(addr.starts_with("ztestsapling1"), "{addr}");
        check_payee(addr, Network::Test, false).expect("a shielded testnet payee without nu63");
        assert!(check_payee(addr, Network::Main, true).is_err(), "not a mainnet address");
    }
    assert!(a[0] != a[1] && a[1] != a[2] && a[0] != a[2]);
}

#[test]
fn a_bill_above_the_pairing_limit_never_reaches_the_wallet() {
    let (mut a, _, _, _) = paired("Rowan");
    let over = vec![PaymentSpec { address: demo_address(1), amount_zat: MAX_ZAT + 1, label: None }];
    assert!(a.request_payment(&over, &mut OsEntropy).is_err());
    let at = vec![PaymentSpec { address: demo_address(1), amount_zat: MAX_ZAT, label: None }];
    assert!(a.request_payment(&at, &mut OsEntropy).is_ok(), "the limit itself is allowed");
}

#[test]
fn offers_and_names_the_wallet_refuses() {
    let (a, _) = app();
    let text = a.offer_text().unwrap();
    assert!(message(WalletPairing::new(&text, NOW + 301, "Josh".into()).err().unwrap()).contains("Expired"));
    assert!(WalletPairing::new(&text, NOW + 300, "Josh".into()).is_ok(), "the last second of the offer");
    assert!(WalletPairing::new("zeconnect1:not-an-offer", NOW, "Josh".into()).is_err());
    assert!(WalletPairing::new("", NOW, "Josh".into()).is_err());
    assert!(WalletPairing::new(&text, NOW, String::new()).is_err(), "an empty name");
    assert!(WalletPairing::new(&text, NOW, "x".repeat(65)).is_err(), "a name past 64 bytes");
    assert!(WalletPairing::new(&text, NOW, "x".repeat(64)).is_ok(), "a 64-byte name");
    assert!(WalletPairing::new(&text, NOW, "Jo\u{7}sh".into()).is_err(), "a control character");
}

#[test]
fn a_frame_from_another_pairing_leaves_the_wallet_waiting() {
    let (a, m0) = app();
    let (_, other_m0) = app();
    let mut w = WalletPairing::new(&a.offer_text().unwrap(), NOW, "Josh".into()).unwrap();
    assert!(w.on_msg0(&other_m0.frame, NOW).is_err());
    assert!(w.on_msg0(&m0.frame, NOW).is_ok(), "the right message 0 still pairs");
    assert!(w.take_session().is_err(), "no session before message 2");
}

#[test]
fn the_qr_code_is_an_svg_and_too_long_text_is_refused() {
    let svg = qr_svg("https://example/wallet.html#zeconnect1:abc", "#1C1C1C", "#FFFFFF").unwrap();
    assert!(svg.contains("<svg") && svg.contains("#1C1C1C"));
    assert!(qr_svg(&"x".repeat(8000), "#000", "#fff").is_err());
}

const ALL: u32 = 0b1_1111;
const SEED: [u8; 32] = [42; 32];

/// The app asks for `modules`; the wallet grants `grant`; the app's view of the grant.
fn grant(a: &mut Session, w: &mut WalletSession, modules: u32, grant: u32, since: u64) -> zeconnect::access::AccessGrant {
    let (rid, out) = a.request_access(Modules::from_bits(modules), &mut OsEntropy).unwrap();
    let ev = w.receive(&out.id, &out.frame).unwrap();
    assert_eq!((ev.kind.as_str(), ev.modules, ev.request_id.as_deref()), ("accessRequest", Some(modules), Some(&rid[..])));
    let Event::AccessGrant(g) = to_app(a, &w.grant_access(&rid, grant, since).unwrap()) else { panic!("not a grant") };
    g
}

/// The wallet's event for a frame the app sent.
fn to_wallet(w: &mut WalletSession, out: &zeconnect::Outgoing) -> WalletEvent {
    w.receive(&out.id, &out.frame).unwrap()
}

#[test]
fn the_wallet_declares_queries_access_and_view_only() {
    let (a, _, _, _) = paired("Josh");
    let h = a.wallet_hello();
    assert!(h.access() && h.view_only() && h.multi_recipient() && h.nu63());
}

#[test]
fn a_grant_holds_only_what_the_person_chose() {
    let (mut a, mut w, _, _) = paired("Josh");
    let g = grant(&mut a, &mut w, ALL, 0b0_1001, 0);
    assert_eq!((g.granted.bits(), g.supported.bits(), g.since), (0b0_1001, ALL, 0));
    assert_eq!(w.granted(), 0b0_1001);
    let (rid, out) = a.request_access(Modules::from_bits(0b10), &mut OsEntropy).unwrap();
    to_wallet(&mut w, &out);
    assert!(w.grant_access(&rid, 0b0_1011 | 0b100, 0).is_err(), "a module nobody asked for");
    assert!(w.grant_access(&rid, 0b0_1011, 0).is_ok(), "what was held plus what was asked");
}

#[test]
fn each_session_has_its_own_shielded_address_for_its_whole_life() {
    let (mut a, mut w, _, _) = paired("Josh");
    let (mut b, mut v, _, _) = paired("Josh");
    grant(&mut a, &mut w, 1, 1, 0);
    grant(&mut b, &mut v, 1, 1, 0);
    let ask = |a: &mut Session, w: &mut WalletSession| {
        let (qid, out) = a.query_address(&mut OsEntropy).unwrap();
        let ev = to_wallet(w, &out);
        assert_eq!((ev.kind.as_str(), ev.query_id.as_deref()), ("addressQuery", Some(&qid[..])));
        let Event::Address(r) = to_app(a, &w.answer_address(&qid).unwrap()) else { panic!("not an address") };
        r.address
    };
    let first = ask(&mut a, &mut w);
    check_session_address(&first, Network::Test).expect("a shielded testnet unified address");
    assert!(first.starts_with("utest1"), "{first}");
    assert_eq!(ask(&mut a, &mut w), first, "the same address again");
    assert_ne!(ask(&mut b, &mut v), first, "another session's address differs");
}

#[test]
fn a_query_for_a_module_not_granted_is_refused_on_both_sides() {
    let (mut a, mut w, _, _) = paired("Josh");
    grant(&mut a, &mut w, 0b1001, 0b1000, 0);
    assert!(a.query_address(&mut OsEntropy).is_err(), "the app does not send it");
    assert!(message(w.answer_address(&[1; 16]).err().unwrap()).contains("UnknownQuery"), "the wallet has no such query");
}

#[test]
fn sign_in_keys_are_per_origin_and_stable() {
    let sign = |origin: &str| {
        let (mut a, mut w, _, _) = paired("Josh");
        grant(&mut a, &mut w, 2, 2, 0);
        let (qid, out) = a.request_sign_in(origin, [5; 32], NOW, NOW + 600, &[2], &mut OsEntropy).unwrap();
        let ev = to_wallet(&mut w, &out);
        assert_eq!((ev.kind.as_str(), ev.origin.as_deref()), ("signInRequest", Some(origin)));
        let frames = w.answer_sign_in(&qid, true, &SEED, NOW).unwrap();
        assert!(frames.len() > 1, "an ML-DSA-65 key and signature take more than one frame");
        let mut last = None;
        for f in &frames {
            last = Some(to_app(&mut a, f));
        }
        let Some(Event::SignIn { outcome: SignInOutcome::Signed { public_key, .. }, .. }) = last else { panic!("not signed") };
        public_key
    };
    let club = sign("https://club.example");
    assert_eq!(club.len(), 1952);
    assert_eq!(sign("https://club.example"), club, "the same origin, another session: the same key");
    assert_ne!(sign("https://explorer.example"), club, "another origin: another key");
}

#[test]
fn a_declined_sign_in_carries_no_key() {
    let (mut a, mut w, _, _) = paired("Josh");
    grant(&mut a, &mut w, 2, 2, 0);
    let (qid, out) = a.request_sign_in("https://club.example", [5; 32], NOW, NOW + 600, &[2], &mut OsEntropy).unwrap();
    to_wallet(&mut w, &out);
    let frames = w.answer_sign_in(&qid, false, &SEED, NOW).unwrap();
    assert_eq!(frames.len(), 1);
    let f = &frames[0];
    let ev = to_app(&mut a, f);
    assert!(matches!(ev, Event::SignIn { outcome: SignInOutcome::Declined, .. }), "{ev:?}");
}

#[test]
fn full_history_starts_at_the_chosen_since_and_app_history_is_empty() {
    let now = NOW + 100;
    let (mut a, mut w, _, _) = paired("Josh");
    let since = now - 10 * 86_400;
    grant(&mut a, &mut w, 0b1_0100, 0b1_0000, since);
    let (qid, out) = a.query_history(0, &mut OsEntropy).unwrap();
    let ev = to_wallet(&mut w, &out);
    assert_eq!((ev.kind.as_str(), ev.full), ("historyQuery", Some(true)));
    let Event::History(h) = to_app(&mut a, &w.answer_history(&qid, true, NOW, now).unwrap()) else { panic!("not history") };
    let days: Vec<_> = h.entries.iter().map(|e| (now - e.time) / 86_400).collect();
    assert_eq!(days, [2, 5, 9], "entries from the last ten days, newest first");
    assert_eq!(h.since, since);
    let all: u64 = PRETEND_HISTORY.iter().map(|&(_, i, _)| i).sum::<u64>() - PRETEND_HISTORY.iter().map(|&(_, _, o)| o).sum::<u64>();
    assert_eq!(all, PRETEND_BALANCE_ZAT);

    let (mut c, mut x, _, _) = paired("Josh");
    grant(&mut c, &mut x, 0b1_0000, 0b1_0000, now - 60 * 86_400);
    let (qid, out) = c.query_history(0, &mut OsEntropy).unwrap();
    to_wallet(&mut x, &out);
    let Event::History(h) = to_app(&mut c, &x.answer_history(&qid, true, NOW, now).unwrap()) else { panic!("not history") };
    assert_eq!(h.entries.len(), PRETEND_HISTORY.len(), "every pretend entry passes the app's checks");
    // A second grant while fullHistory is held keeps its since.
    let g = grant(&mut c, &mut x, 0b1, 0b1_0001, now - 60 * 86_400);
    assert_eq!(g.since, now - 60 * 86_400);
    let (rid, out) = c.request_access(Modules::from_bits(0b1000), &mut OsEntropy).unwrap();
    to_wallet(&mut x, &out);
    assert!(x.grant_access(&rid, 0b1_1001, now).is_err(), "a moved since is refused");

    let (mut b, mut v, _, _) = paired("Josh");
    grant(&mut b, &mut v, 0b100, 0b100, 0);
    let (qid, out) = b.query_history(0, &mut OsEntropy).unwrap();
    assert_eq!(to_wallet(&mut v, &out).full, Some(false));
    let Event::History(h) = to_app(&mut b, &v.answer_history(&qid, false, NOW, now).unwrap()) else { panic!("not history") };
    assert!(h.read && h.entries.is_empty() && h.since == NOW);
}

#[test]
fn can_pay_answers_four_amounts_a_day_then_limited() {
    let (mut a, mut w, _, _) = paired("Josh");
    grant(&mut a, &mut w, 8, 8, 0);
    let mut ask = |zat: u64| {
        let (qid, out) = a.query_can_pay(zat, &mut OsEntropy).unwrap();
        assert_eq!(to_wallet(&mut w, &out).zat, Some(zat));
        let r = w.answer_can_pay(&qid, zat, NOW).unwrap();
        let o = &r.outgoing;
        let Event::CanPay(c) = to_app(&mut a, o) else { panic!("not canPay") };
        (r.answer, c.answer)
    };
    let edge = PRETEND_BALANCE_ZAT - PRETEND_FEE_ZAT;
    assert_eq!(ask(30_000_000), ("yes".into(), CanPay::Yes));
    assert_eq!(ask(edge.min(MAX_ZAT)), ("yes".into(), CanPay::Yes));
    assert_eq!(ask(30_000_000), ("yes".into(), CanPay::Yes), "an amount already answered does not count again");
    assert_eq!(ask(1), ("yes".into(), CanPay::Yes));
    assert_eq!(ask(2), ("yes".into(), CanPay::Yes));
    assert_eq!(ask(3), ("limited".into(), CanPay::Limited), "a fifth amount");
}

#[test]
fn can_pay_says_no_past_the_pretend_balance() {
    let (mut a, mut w, _, _) = paired_with("Josh", 200_000_000);
    grant(&mut a, &mut w, 8, 8, 0);
    for (zat, want) in [(PRETEND_BALANCE_ZAT - PRETEND_FEE_ZAT, "yes"), (PRETEND_BALANCE_ZAT - PRETEND_FEE_ZAT + 1, "no")] {
        let (qid, out) = a.query_can_pay(zat, &mut OsEntropy).unwrap();
        to_wallet(&mut w, &out);
        assert_eq!(w.answer_can_pay(&qid, zat, NOW).unwrap().answer, want, "{zat}");
    }
}

#[test]
fn a_withdrawal_narrows_the_grant_and_the_app_stops_asking() {
    let (mut a, mut w, _, _) = paired("Josh");
    grant(&mut a, &mut w, 0b1001, 0b1001, 0);
    let Event::AccessGrant(g) = to_app(&mut a, &w.withdraw(0b1000).unwrap()) else { panic!("not a grant") };
    assert!(g.is_withdrawal() && g.granted.bits() == 0b1000);
    assert!(a.query_address(&mut OsEntropy).is_err(), "address withdrawn");
    assert!(a.query_can_pay(1, &mut OsEntropy).is_ok(), "canPay kept");
    assert!(w.withdraw(0b1001).is_err(), "a withdrawal never adds");
}

#[test]
fn a_view_only_app_cannot_ask_for_a_payment() {
    let (mut a, w, _, _) = paired_with("Josh", 0);
    assert!(w.view_only());
    assert!(a.request_payment(&bill(), &mut OsEntropy).is_err());
    let (_, w2, _, _) = paired("Josh");
    assert!(!w2.view_only(), "an app with a limit is not view only");
}

#[test]
fn a_status_query_reports_what_the_person_answered() {
    for (approved, want) in [(true, RequestState::NotBuilt), (false, RequestState::Declined)] {
        let (mut a, mut w, _, _) = paired("Josh");
        let (rid, out) = a.request_payment(&bill(), &mut OsEntropy).unwrap();
        to_wallet(&mut w, &out);
        to_app(&mut a, &w.send_result(&rid, approved).unwrap());
        let (qid, out) = a.query_request_status(rid, &mut OsEntropy).unwrap();
        let ev = to_wallet(&mut w, &out);
        assert_eq!((ev.kind.as_str(), ev.request_id.as_deref()), ("requestStatusQuery", Some(&rid[..])));
        let Event::RequestStatus(r) = to_app(&mut a, &w.answer_request_status(&qid, &rid, approved).unwrap()) else {
            panic!("not a status")
        };
        assert_eq!(r.state, want);
    }
}

#[test]
fn a_revoke_ends_the_session_for_the_app() {
    let (mut a, mut w, _, _) = paired("Josh");
    assert!(matches!(to_app(&mut a, &w.revoke().unwrap()), Event::Revoked));
    assert!(a.request_payment(&bill(), &mut OsEntropy).is_err());
}
