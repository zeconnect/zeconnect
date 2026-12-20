//! The demo wallet as the table calls it, against the core's app side in
//! the same memory: pairing, a request to three payees and its answer
//! (approved and declined), the demo payees, the QR code, and refusals.
//! Runs in a browser only (wasm-bindgen-test-runner).
#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use wasm_bindgen::{JsError, JsValue};
use wasm_bindgen_test::wasm_bindgen_test as test;
use zeconnect::crypto::OsEntropy;
use zeconnect::handshake::AppPairing;
use zeconnect::messages::{AppHello, Network, ResultStatus};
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
    let route = Route {
        relay: "https://mailbox.example".into(),
        ohttp_relay: "https://relay.example/".into(),
        keys_hash: [7; 32],
    };
    let hello = AppHello { app_name: "The table".into(), max_zat: MAX_ZAT, return_link: None };
    AppPairing::new(&route, hello, NOW, 300, &mut OsEntropy).unwrap()
}

/// Pairs the core's app side with the demo wallet; returns both sessions
/// and the two confirmation codes.
fn paired(name: &str) -> (Session, WalletSession, String, String) {
    let (mut a, m0) = app();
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
