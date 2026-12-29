//! Handshake and session behaviour through crate-internal entry points.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use crate::Error;
use crate::crypto::{Entropy, FRAME_LEN, sha256};
use crate::handshake::{AppPairing, Paired, WalletPairing};
use crate::messages::{AppHello, CAP_HANDOFF_RETURN, CAP_MULTI_RECIPIENT, CAP_NU63, CAP_QUERIES, Network, WalletHello};
use crate::offer::Route;
use crate::session::{Incoming, MAX_SKIP, Session};

fn route() -> Route {
    Route {
        relay: "https://relay.example".into(),
        ohttp_relay: "https://ohttp.example".into(),
        keys_hash: [5; 32],
    }
}

/// Deterministic entropy: SHA-256(seed || counter) stream.
pub(crate) struct Seeded(pub [u8; 32], pub u64);
impl Entropy for Seeded {
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let b = sha256(&[&self.0, &self.1.to_be_bytes()]);
            self.1 += 1;
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
    }
}

pub(crate) const NOW: u64 = 1_800_000_000;
/// A session's state in the version 6 layout: version 7 with no swap
/// pending ids, its trailing empty list cut and the version byte set to 6.
/// Older layouts in these tests are cut back from it.
pub(crate) trait V6 {
    fn to_v6(&self) -> Vec<u8>;
}

impl V6 for Session {
    fn to_v6(&self) -> Vec<u8> {
        let mut b = self.to_bytes().unwrap().to_vec();
        // swap pending count 2, access supported 4, granted 4, since 8,
        // open count 1
        assert_eq!((b[0], &b[b.len() - 19..]), (9, &[0u8; 19][..]), "version 9, no swap pending, no access state");
        b.truncate(b.len() - 19);
        b[0] = 6;
        b
    }
}

pub(crate) fn wh() -> WalletHello {
    WalletHello { wallet_name: "Example Wallet".into(), network: Network::Test, caps: CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES, max_payments: 0 }
}
pub(crate) fn ah() -> AppHello {
    AppHello { app_name: "Example App".into(), max_zat: 100_000_000, return_link: None }
}

pub(crate) fn pair(seed: u8) -> (Paired<WalletHello>, Paired<AppHello>) {
    pair_hellos(seed, wh(), ah())
}

pub(crate) fn pair_hellos(seed: u8, w_hello: WalletHello, a_hello: AppHello) -> (Paired<WalletHello>, Paired<AppHello>) {
    let mut ra = Seeded([seed; 32], 0);
    let mut rw = Seeded([seed ^ 0xFF; 32], 0);
    let (mut app, m0) = AppPairing::new(&route(), a_hello, NOW, 120, &mut ra).unwrap();
    let mut w = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW + 1, w_hello).unwrap();
    assert_eq!(m0.id, w.msg0_id());
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    assert_eq!(m1.id, app.msg1_id());
    let (pa, m2) = app.on_msg1(&m1.frame, NOW + 2, &mut ra).unwrap();
    assert_eq!(m2.id, w.msg2_id());
    let pw = w.on_msg2(&m2.frame, NOW).unwrap();
    for f in [&m0.frame, &m1.frame, &m2.frame] {
        assert_eq!(f.len(), FRAME_LEN);
    }
    (pa, pw)
}

#[test]
fn honest_pairing_agrees() {
    let (pa, pw) = pair(1);
    assert_eq!(pa.peer_hello, wh());
    assert_eq!(pw.peer_hello, ah());
    assert_eq!(pa.confirmation_code, pw.confirmation_code);
    assert_eq!(pa.confirmation_code.len(), 6);
    let (pa2, _) = pair(2);
    assert_ne!(pa.session.poll_ids(1), pa2.session.poll_ids(1), "sessions must not share ids");
}

fn setup() -> (AppPairing, WalletPairing, crate::Outgoing, Seeded, Seeded) {
    let mut ra = Seeded([3; 32], 0);
    let (app, m0) = AppPairing::new(&route(), ah(), NOW, 120, &mut ra).unwrap();
    let w = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW, wh()).unwrap();
    (app, w, m0, ra, Seeded([4; 32], 0))
}

#[test]
fn every_byte_of_message1_is_authenticated() {
    let (mut app, mut w, m0, mut ra, mut rw) = setup();
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    for pos in [0, 1119, 1120, 2000, FRAME_LEN - 1] {
        let mut f = m1.frame.clone();
        f[pos] ^= 0x01;
        assert!(app.on_msg1(&f, NOW, &mut ra).is_err(), "flip at {pos} accepted");
    }
    // failures did not consume the offer
    assert!(app.on_msg1(&m1.frame, NOW, &mut ra).is_ok());
    // replay of the same message 1 is refused
    assert_eq!(app.on_msg1(&m1.frame, NOW, &mut ra).err(), Some(Error::State("offer already used")));
}

#[test]
fn message2_tamper_and_wrong_length_refused_then_honest_accepted() {
    let (mut app, mut w, m0, mut ra, mut rw) = setup();
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    let (_, m2) = app.on_msg1(&m1.frame, NOW, &mut ra).unwrap();
    for pos in [0, 1135, 1136, FRAME_LEN - 1] {
        let mut f = m2.frame.clone();
        f[pos] ^= 0x80;
        assert!(w.on_msg2(&f, NOW).is_err(), "flip at {pos} accepted");
    }
    assert!(w.on_msg2(&m2.frame[..FRAME_LEN - 1], NOW).is_err());
    assert!(w.on_msg2(&m2.frame, NOW).is_ok());
    assert!(w.on_msg2(&m2.frame, NOW).is_err(), "second message 2 accepted");
}

#[test]
fn wallet_refuses_key_not_matching_commit() {
    // message 0 from a different pairing (valid key, wrong commit, wrong psk)
    let (_, mut w, _, _, mut rw) = setup();
    let mut r = Seeded([9; 32], 0);
    let (_, other_m0) = AppPairing::new(&route(), ah(), NOW, 120, &mut r).unwrap();
    assert_eq!(w.on_msg0(&other_m0.frame, NOW, &mut rw).err(), Some(Error::Crypto));
}

#[test]
fn expiry_bounds() {
    let mut ra = Seeded([5; 32], 0);
    let (mut app, m0) = AppPairing::new(&route(), ah(), NOW, 120, &mut ra).unwrap();
    let text = app.offer_text().unwrap();
    assert!(WalletPairing::from_offer_text(&text, NOW + 120, wh()).is_ok()); // at expiry
    assert_eq!(WalletPairing::from_offer_text(&text, NOW + 121, wh()).err(), Some(Error::Expired));
    let mut w = WalletPairing::from_offer_text(&text, NOW, wh()).unwrap();
    let m1 = w.on_msg0(&m0.frame, NOW, &mut Seeded([6; 32], 0)).unwrap();
    assert_eq!(app.on_msg1(&m1.frame, NOW + 121, &mut ra).err(), Some(Error::Expired));
    assert!(app.on_msg1(&m1.frame, NOW + 120, &mut ra).is_ok());
    for ttl in [0, 301] {
        assert!(AppPairing::new(&route(), ah(), NOW, ttl, &mut ra).is_err());
    }
    assert!(AppPairing::new(&route(), ah(), NOW, 300, &mut ra).is_ok());
}

/// The wallet refuses every handshake step after the offer's expiry (§2):
/// message 0 and message 2, each at expiry and one second past it.
#[test]
fn wallet_steps_refused_after_expiry() {
    let mut ra = Seeded([7; 32], 0);
    let (mut app, m0) = AppPairing::new(&route(), ah(), NOW, 120, &mut ra).unwrap();
    let text = app.offer_text().unwrap();

    let mut late = WalletPairing::from_offer_text(&text, NOW, wh()).unwrap();
    assert_eq!(late.on_msg0(&m0.frame, NOW + 121, &mut Seeded([8; 32], 0)).err(), Some(Error::Expired));
    // still waiting for message 0: refused for the time, not consumed
    assert!(late.on_msg0(&m0.frame, NOW + 120, &mut Seeded([8; 32], 0)).is_ok());

    let mut w = WalletPairing::from_offer_text(&text, NOW, wh()).unwrap();
    let m1 = w.on_msg0(&m0.frame, NOW + 120, &mut Seeded([8; 32], 0)).unwrap();
    let (_, m2) = app.on_msg1(&m1.frame, NOW + 120, &mut ra).unwrap();
    assert_eq!(w.on_msg2(&m2.frame, NOW + 121).err(), Some(Error::Expired));
    assert_eq!(w.on_msg2(&m2.frame, u64::MAX).err(), Some(Error::Expired));
    assert!(w.on_msg2(&m2.frame, NOW + 120).is_ok(), "at expiry is still in time");
}

fn send(s: &mut Session, body: &[u8]) -> crate::Outgoing {
    s.seal(0x10, body).unwrap()
}

#[test]
fn session_in_order_out_of_order_replay() {
    let (pa, pw) = pair(7);
    let (mut a, mut w) = (pa.session, pw.session);
    let f: Vec<_> = (0..4u8).map(|i| send(&mut a, &[i])).collect();
    // ids rotate and the receiver polls exactly the next id
    assert_eq!(w.poll_ids(1), vec![f[0].id]);
    assert!(f.windows(2).all(|p| p[0].id != p[1].id));
    // deliver 2, 0, 3, 1
    for i in [2usize, 0, 3, 1] {
        assert_eq!(w.open_raw(&f[i].id, &f[i].frame).unwrap(), Incoming::Body { ty: 0x10, body: vec![i as u8], prev: false });
    }
    // replay of any delivered frame is refused
    for x in &f {
        assert!(w.open_raw(&x.id, &x.frame).is_err());
    }
    // the reverse direction works and uses distinct ids
    let back = w.seal(0x11, b"r").unwrap();
    assert!(!f.iter().any(|x| x.id == back.id));
    assert_eq!(a.open_raw(&back.id, &back.frame).unwrap(), Incoming::Body { ty: 0x11, body: b"r".to_vec(), prev: false });
}

/// A window wider than the session can open is capped at MAX_SKIP + 1 ids
/// (the clients' wide poll asks for 1 << 16), and every id in it opens.
#[test]
fn poll_window_is_capped_at_what_opens() {
    let (pa, pw) = pair(9);
    let (mut a, w) = (pa.session, pw.session);
    let cap = MAX_SKIP as usize + 1;
    for window in [MAX_SKIP + 1, MAX_SKIP + 2, 1 << 16, u64::MAX] {
        assert_eq!(w.poll_ids(window).len(), cap, "window {window}");
    }
    assert_eq!(w.poll_ids(4).len(), 4);
    let f: Vec<_> = (0..cap).map(|_| send(&mut a, b"x")).collect();
    assert_eq!(w.poll_ids(1 << 16), f.iter().map(|x| x.id).collect::<Vec<_>>());
    let mut w = w;
    let last = f.last().unwrap();
    assert!(w.open_raw(&last.id, &last.frame).is_ok(), "the widest polled id opens");
}

#[test]
fn skip_window_bound() {
    let (pa, pw) = pair(8);
    let (mut a, mut w) = (pa.session, pw.session);
    let f: Vec<_> = (0..=MAX_SKIP + 1).map(|_| send(&mut a, b"x")).collect();
    let last = f.last().unwrap(); // MAX_SKIP + 1 ahead
    assert!(w.open_raw(&last.id, &last.frame).is_err());
    let edge = &f[MAX_SKIP as usize]; // exactly MAX_SKIP ahead
    assert!(w.open_raw(&edge.id, &edge.frame).is_ok());
    assert!(w.open_raw(&f[0].id, &f[0].frame).is_ok()); // skipped key kept
    assert!(w.open_raw(&last.id, &last.frame).is_ok()); // now within window
}

#[test]
fn tampered_session_frame_leaves_state_unchanged() {
    let (pa, pw) = pair(9);
    let (mut a, mut w) = (pa.session, pw.session);
    let f = send(&mut a, b"hello");
    let mut bad = f.frame.clone();
    bad[100] ^= 1;
    assert!(w.open_raw(&f.id, &bad).is_err());
    assert!(w.open_raw(&f.id, &f.frame[..FRAME_LEN - 1]).is_err());
    let mut wrong_id = f.id;
    wrong_id[0] ^= 1;
    assert!(w.open_raw(&wrong_id, &f.frame).is_err());
    assert!(w.open_raw(&f.id, &f.frame).is_ok());
}

#[test]
fn revoke_both_sides() {
    let (pa, pw) = pair(10);
    let (mut a, mut w) = (pa.session, pw.session);
    let r = w.revoke().unwrap();
    assert!(w.is_revoked() && w.poll_ids(4).is_empty());
    assert_eq!(w.seal(0x11, b"x").err(), Some(Error::Revoked));
    assert_eq!(a.open_raw(&r.id, &r.frame).unwrap(), Incoming::Revoked);
    assert!(a.is_revoked());
    assert_eq!(a.seal(0x10, b"x").err(), Some(Error::Revoked));
}

#[test]
fn wallet_refuses_right_psk_wrong_key() {
    use crate::crypto::{self, KEM_PK_LEN};
    use crate::handshake::{handshake_id, msg0_key};
    let (app, mut w, m0, _, mut rw) = setup();
    let (offer, _) = crate::offer::Offer::from_text(&app.offer_text().unwrap()).unwrap();
    let (_, other_pk) = crypto::kem_keygen(&mut Seeded([11; 32], 0));
    let mut pt = other_pk.to_vec();
    pt.resize(FRAME_LEN - 16, 0);
    let id0 = handshake_id(&offer.psk, 0);
    let forged = crypto::seal(&msg0_key(&offer.psk), 0, &id0, &pt);
    assert_eq!(w.on_msg0(&forged, NOW, &mut rw).err(), Some(Error::CommitMismatch));
    // non-zero padding after the right key
    let real = crypto::open(&msg0_key(&offer.psk), 0, &id0, &m0.frame).unwrap();
    let mut padded = real.clone();
    padded[KEM_PK_LEN + 32 + 5] = 1;
    let bad = crypto::seal(&msg0_key(&offer.psk), 0, &id0, &padded);
    assert!(w.on_msg0(&bad, NOW, &mut rw).is_err());
    assert!(w.on_msg0(&m0.frame, NOW, &mut rw).is_ok());
}

#[test]
fn skipped_key_store_is_capped() {
    let (pa, pw) = pair(12);
    let (mut a, mut w) = (pa.session, pw.session);
    let m = MAX_SKIP as usize;
    let f: Vec<_> = (0..=2 * m + 1).map(|_| send(&mut a, b"x")).collect();
    assert!(w.open_raw(&f[m].id, &f[m].frame).is_ok()); // skips 0..m
    assert!(w.open_raw(&f[2 * m + 1].id, &f[2 * m + 1].frame).is_ok()); // skips m+1..=2m
    // 2m skipped keys were derived; only the newest MAX_SKIP are kept
    assert!(w.open_raw(&f[0].id, &f[0].frame).is_err(), "oldest skipped key kept past the cap");
    assert!(w.open_raw(&f[m + 1].id, &f[m + 1].frame).is_ok());
    assert!(w.open_raw(&f[2 * m].id, &f[2 * m].frame).is_ok());
}

// ------------------------------------------------- typed API and rekey

use crate::messages::{PaymentResult, ResultStatus};
use crate::payment::PaymentSpec;
use crate::session::{Event, REKEY_MESSAGES, REKEY_SECS, T_PAYMENT_REQUEST, T_PAYMENT_RESULT};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

fn test_ua(b: u8) -> String {
    unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([b; 43]))])
        .unwrap()
        .encode(&NetworkType::Test)
}
fn spec(b: u8, z: u64) -> PaymentSpec {
    PaymentSpec { address: test_ua(b), amount_zat: z, label: None, transparent: false }
}
fn rng() -> Seeded {
    Seeded([42; 32], 0)
}
fn broadcast(id: [u8; 16]) -> PaymentResult {
    PaymentResult { request_id: id, status: ResultStatus::Broadcast, txid: [0xAB; 32], reason: String::new() }
}

#[test]
fn request_result_round_trip() {
    let (pa, pw) = pair(20);
    let (mut a, mut w) = (pa.session, pw.session);
    let (rid, f) = a.request_payment(&[spec(1, 150_000), spec(2, 250_000)], 0, &mut rng()).unwrap();
    assert_eq!(a.pending_requests(), &[rid]);
    let Event::PaymentRequest { request_id, payments, .. } = w.receive(&f.id, &f.frame, &mut rng()).unwrap() else {
        panic!("expected request")
    };
    assert_eq!(request_id, rid);
    assert_eq!(payments.iter().map(|p| p.amount_zat).collect::<Vec<_>>(), vec![150_000, 250_000]);
    let r = w.send_result(&broadcast(rid)).unwrap();
    assert_eq!(w.send_result(&broadcast(rid)).err(), Some(Error::UnknownRequest), "second result");
    assert_eq!(a.receive(&r.id, &r.frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(rid)));
    assert!(a.pending_requests().is_empty());
    assert!(a.receive(&r.id, &r.frame, &mut rng()).is_err(), "replayed result");
}

#[test]
fn every_status_crosses_the_session_once() {
    let (pa, pw) = pair(20);
    let (mut a, mut w) = (pa.session, pw.session);
    let mut ra = Seeded([7; 32], 0);
    for (i, (status, txid)) in [
        (ResultStatus::Broadcast, [0xAB; 32]),
        (ResultStatus::Declined, [0; 32]),
        (ResultStatus::NotBuilt, [0; 32]),
        (ResultStatus::BuiltUnsent, [0xCD; 32]),
        (ResultStatus::BuiltUnsent, [0; 32]),
    ]
    .into_iter()
    .enumerate()
    {
        let (rid, f) = a.request_payment(&[spec(i as u8 + 1, 1000)], 0, &mut ra).unwrap();
        w.receive(&f.id, &f.frame, &mut rng()).unwrap();
        let res = PaymentResult { request_id: rid, status, txid, reason: String::new() };
        let r = w.send_result(&res).unwrap();
        assert_eq!(w.send_result(&res).err(), Some(Error::UnknownRequest), "{status:?} answered twice");
        assert_eq!(a.receive(&r.id, &r.frame, &mut rng()).unwrap(), Event::PaymentResult(res), "{status:?}");
        assert!(a.pending_requests().is_empty(), "{status:?}");
    }
}

#[test]
fn multi_recipient_needs_the_wallet_capability_on_both_sides() {
    let (pa, pw) = pair(21);
    let (mut a, mut w) = (pa.session, pw.session);
    a.wallet_hello_mut_for_test().caps = CAP_NU63;
    w.wallet_hello_mut_for_test().caps = CAP_NU63;
    let two = [spec(1, 1000), spec(2, 1000)];
    assert_eq!(a.request_payment(&two, 0, &mut rng()).err(), Some(Error::MultiRecipientUnsupported));
    assert!(a.request_payment(&two[..1], 0, &mut rng()).is_ok()); // one payee still fine
    // an app that skips its own check is still refused by the wallet
    let uri = crate::payment::build_request(&two, Network::Test, 1_000_000, true, true, 0).unwrap();
    let mut body = vec![7u8; 16];
    body.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    body.extend_from_slice(uri.as_bytes());
    let f = a.seal(T_PAYMENT_REQUEST, &body).unwrap();
    let f0 = a.seal(T_PAYMENT_REQUEST, &body).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::MultiRecipientUnsupported));
    assert_eq!(w.receive(&f0.id, &f0.frame, &mut rng()).err(), Some(Error::MultiRecipientUnsupported));
}

fn sapling_spec(b: u8, z: u64) -> PaymentSpec {
    use zcash_address::{ToAddress, ZcashAddress};
    PaymentSpec { address: ZcashAddress::from_sapling(NetworkType::Test, [b; 43]).encode(), amount_zat: z, label: None, transparent: false }
}
fn sapling_ua_spec(b: u8, z: u64) -> PaymentSpec {
    let items = vec![Uitem::Data(Receiver::Sapling([b; 43])), Uitem::Data(Receiver::P2pkh([b; 20]))];
    PaymentSpec { address: unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&NetworkType::Test), amount_zat: z, label: None, transparent: false }
}
fn orchard_sapling_spec(b: u8, z: u64) -> PaymentSpec {
    let items = vec![Uitem::Data(Receiver::Sapling([b; 43])), Uitem::Data(Receiver::Orchard([b; 43]))];
    PaymentSpec { address: unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&NetworkType::Test), amount_zat: z, label: None, transparent: false }
}
/// §6.2 rule 7: an Orchard receiver needs `nu63`,
/// checked by the app before sending and by the wallet on receipt.
#[test]
fn orchard_payee_needs_nu63_on_both_sides() {
    let (pa, pw) = pair(23);
    let (mut a, mut w) = (pa.session, pw.session);
    a.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT;
    w.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT;
    // app side: Orchard-only, and Orchard with Sapling
    assert_eq!(a.request_payment(&[spec(1, 1000)], 0, &mut rng()).err(), Some(Error::OrchardNeedsNu63));
    assert_eq!(a.request_payment(&[orchard_sapling_spec(1, 1000)], 0, &mut rng()).err(), Some(Error::OrchardNeedsNu63));
    assert!(a.pending_requests().is_empty());
    // wallet side: an app that skips its own check is refused on receipt
    let uri = crate::payment::build_request(&[spec(1, 1000), orchard_sapling_spec(2, 1000)], Network::Test, 1_000_000, true, true, 0)
        .unwrap();
    let f = raw_request(&mut a, [8; 16], &uri);
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::OrchardNeedsNu63));
    assert!(w.pending_requests().is_empty(), "refused request not queued");
    // the same request is accepted once the wallet declared nu63
    w.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT | CAP_NU63;
    let f = raw_request(&mut a, [8; 16], &uri);
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
}

/// §6.2 rule 1 (ZIP 219): a Sapling address, or a Unified Address whose only
/// shielded receiver is Sapling, is refused as a payee on both sides, in any
/// position of a request, with or without `nu63`.
#[test]
fn sapling_only_payee_refused_on_both_sides() {
    let (pa, pw) = pair(24);
    let (mut a, mut w) = (pa.session, pw.session);
    a.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT | CAP_NU63;
    w.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT | CAP_NU63;
    for bad in [sapling_spec(3, 1000), sapling_ua_spec(3, 1000)] {
        assert_eq!(a.request_payment(std::slice::from_ref(&bad), 0, &mut rng()).err(), Some(Error::NotShielded));
        assert_eq!(a.request_payment(&[spec(1, 1000), bad.clone()], 0, &mut rng()).err(), Some(Error::NotShielded));
        assert_eq!(a.request_payment(&[bad, spec(1, 1000)], 0, &mut rng()).err(), Some(Error::NotShielded));
    }
    // rule 1 is applied before rule 7: without nu63 a Sapling payee is still NotShielded
    a.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT;
    assert_eq!(a.request_payment(&[sapling_spec(3, 1000)], 0, &mut rng()).err(), Some(Error::NotShielded));
    a.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT | CAP_NU63;
    assert!(a.pending_requests().is_empty());
    // wallet side: second payee Sapling-only, written past the app's checks
    for (i, bad) in [sapling_spec(3, 2000), sapling_ua_spec(3, 2000)].into_iter().enumerate() {
        let uri = format!("zcash:?address={}&amount=0.00001&address.1={}&amount.1=0.00002", test_ua(1), bad.address);
        let f = raw_request(&mut a, [9 + i as u8; 16], &uri);
        assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::NotShielded), "{uri}");
    }
    assert!(w.pending_requests().is_empty(), "refused request not queued");
    // honest: Orchard-only and Orchard with Sapling, in one request
    let (_, ok) = a.request_payment(&[spec(1, 1000), orchard_sapling_spec(2, 2000)], 0, &mut rng()).unwrap();
    assert!(matches!(w.receive(&ok.id, &ok.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
}

/// §6.2 rule 1: an allowed transparent payee crosses the session beside a
/// shielded one, and the wallet's event marks it; one the app did not allow is
/// never sent.
#[test]
fn transparent_payee_crosses_the_session() {
    use zcash_address::{ToAddress, ZcashAddress};
    let (pa, pw) = pair(25);
    let (mut a, mut w) = (pa.session, pw.session);
    let t = ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [7; 20]).encode();
    let refused = PaymentSpec { address: t, amount_zat: 2000, label: None, transparent: false };
    assert_eq!(a.request_payment(&[spec(1, 1000), refused.clone()], 0, &mut rng()).err(), Some(Error::NotShielded));
    assert!(a.pending_requests().is_empty());
    let allowed = PaymentSpec { transparent: true, ..refused };
    let (_, f) = a.request_payment(&[spec(1, 1000), allowed.clone()], 0, &mut rng()).unwrap();
    let Ok(Event::PaymentRequest { payments, .. }) = w.receive(&f.id, &f.frame, &mut rng()) else { panic!("refused") };
    assert_eq!(payments.iter().map(|p| (p.address.clone(), p.transparent)).collect::<Vec<_>>(), [(test_ua(1), false), (allowed.address, true)]);
}

#[test]
fn direction_unknown_and_duplicate_ids() {
    let (pa, pw) = pair(22);
    let (mut a, mut w) = (pa.session, pw.session);
    assert_eq!(w.request_payment(&[spec(1, 1)], 0, &mut rng()).err(), Some(Error::WrongDirection));
    assert_eq!(a.send_result(&broadcast([1; 16])).err(), Some(Error::WrongDirection));
    // wallet sends something only an app may send
    let f = w.seal(T_PAYMENT_REQUEST, b"x").unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::WrongDirection));
    // result for a request the app never sent
    let f = w.seal(T_PAYMENT_RESULT, &broadcast([9; 16]).encode().unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::UnknownRequest));
    // the same request id twice
    let uri = crate::payment::build_request(&[spec(1, 5)], Network::Test, 1_000_000, false, true, 0).unwrap();
    let mut body = vec![3u8; 16];
    body.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    body.extend_from_slice(uri.as_bytes());
    let f1 = a.seal(T_PAYMENT_REQUEST, &body).unwrap();
    let f2 = a.seal(T_PAYMENT_REQUEST, &body).unwrap();
    assert!(matches!(w.receive(&f1.id, &f1.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
    assert_eq!(w.receive(&f2.id, &f2.frame, &mut rng()).err(), Some(Error::Malformed("duplicate request id")));
    // unknown type
    let f = a.seal(0x7F, b"").unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("unknown message type")));
}

fn talk(from: &mut Session, to: &mut Session) {
    let rid_ok = from.role() == crate::session::Role::App;
    let f = if rid_ok {
        from.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap().1
    } else {
        from.seal(0x7F, b"").unwrap()
    };
    let r = to.receive(&f.id, &f.frame, &mut rng());
    if rid_ok {
        let Ok(Event::PaymentRequest { request_id, .. }) = r else { panic!("{r:?}") };
        let back = to.send_result(&broadcast(request_id)).unwrap();
        assert!(matches!(from.receive(&back.id, &back.frame, &mut rng()), Ok(Event::PaymentResult(_))));
    } else {
        assert_eq!(r.err(), Some(Error::Malformed("unknown message type"))); // decrypted fine
    }
}

#[test]
fn rekey_with_frames_in_flight() {
    let (pa, pw) = pair(23);
    let (mut a, mut w) = (pa.session, pw.session);
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    assert!(a.start_rekey(NOW, &mut rng()).is_err());
    let in_flight = w.seal(0x7F, b"").unwrap(); // epoch 0, sent before the wallet sees the offer
    let Event::Rekeyed { epoch: 1, reply: Some(accept) } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else {
        panic!()
    };
    assert_eq!(a.receive(&accept.id, &accept.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    assert_eq!((a.epoch(), w.epoch()), (1, 1));
    // the epoch-0 frame still opens from the kept previous epoch
    assert_eq!(a.receive(&in_flight.id, &in_flight.frame, &mut rng()).err(), Some(Error::Malformed("unknown message type")));
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
    // a stale accept is refused
    assert!(a.receive(&accept.id, &accept.frame, &mut rng()).is_err());
}

#[test]
fn simultaneous_rekey_wallet_wins() {
    let (pa, pw) = pair(24);
    let (mut a, mut w) = (pa.session, pw.session);
    let oa = a.start_rekey(NOW, &mut rng()).unwrap();
    let ow = w.start_rekey(NOW, &mut rng()).unwrap();
    // wallet sees the app's offer first: ignored
    assert_eq!(w.receive(&oa.id, &oa.frame, &mut rng()).unwrap(), Event::Ignored);
    let Event::Rekeyed { epoch: 1, reply: Some(acc) } = a.receive(&ow.id, &ow.frame, &mut rng()).unwrap() else { panic!() };
    assert_eq!(w.receive(&acc.id, &acc.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
}

#[test]
fn stale_offer_from_previous_epoch_is_ignored() {
    let (pa, pw) = pair(25);
    let (mut a, mut w) = (pa.session, pw.session);
    let oa = a.start_rekey(NOW, &mut rng()).unwrap();
    let ow = w.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = a.receive(&ow.id, &ow.frame, &mut rng()).unwrap() else { panic!() };
    assert!(matches!(w.receive(&acc.id, &acc.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, .. }));
    // the app's epoch-0 offer arrives late and opens from the previous epoch
    assert_eq!(w.receive(&oa.id, &oa.frame, &mut rng()).unwrap(), Event::Ignored);
    assert_eq!(w.epoch(), 1);
    talk(&mut a, &mut w);
}

#[test]
fn accept_without_offer_and_bad_lengths() {
    let (pa, pw) = pair(26);
    let (mut a, mut w) = (pa.session, pw.session);
    let f = w.seal(crate::session::T_REKEY_ACCEPT, &[0u8; 1120]).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::State("no rekey offered")));
    let f = w.seal(crate::session::T_REKEY_OFFER, &[0u8; 1215]).unwrap();
    assert!(a.receive(&f.id, &f.frame, &mut rng()).is_err());
}

#[test]
fn rekey_due_schedule() {
    let (pa, _) = pair(27);
    let mut a = pa.session;
    assert!(!a.rekey_due(NOW));
    for _ in 0..REKEY_MESSAGES - 1 {
        a.seal(0x7F, b"").unwrap();
    }
    assert!(!a.rekey_due(NOW));
    a.seal(0x7F, b"").unwrap();
    assert!(a.rekey_due(NOW));
    let (pa, _) = pair(28);
    let mut b = pa.session;
    assert!(!b.rekey_due(NOW));
    assert!(!b.rekey_due(NOW + REKEY_SECS - 1));
    assert!(b.rekey_due(NOW + REKEY_SECS));
    b.start_rekey(NOW, &mut rng()).unwrap();
    assert!(!b.rekey_due(NOW + REKEY_SECS), "due while an offer is outstanding");
}

#[test]
fn previous_epoch_kept_until_next_switch() {
    let (pa, pw) = pair(29);
    let (mut a, mut w) = (pa.session, pw.session);
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let x1 = w.seal(0x7F, b"").unwrap();
    let x2 = w.seal(0x7F, b"").unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    assert!(a.poll_ids(1).contains(&x1.id), "previous epoch polled while kept");
    assert!(a.receive(&x1.id, &x1.frame, &mut rng()).is_err_and(|e| e == Error::Malformed("unknown message type")));
    let fresh = w.seal(0x7F, b"").unwrap(); // epoch 1
    assert!(a.receive(&fresh.id, &fresh.frame, &mut rng()).is_err_and(|e| e == Error::Malformed("unknown message type")));
    // a frame of epoch 0 read after the first frame of epoch 1 still opens
    assert!(a.poll_ids(4).contains(&x2.id), "previous epoch dropped at the first new frame");
    assert!(a.receive(&x2.id, &x2.frame, &mut rng()).is_err_and(|e| e == Error::Malformed("unknown message type")));
    assert_eq!(a.receive(&x2.id, &x2.frame, &mut rng()).err(), Some(Error::Crypto), "consumed frame opened twice");
    // the next switch deletes epoch 0
    let x3 = w.seal(0x7F, b"").unwrap(); // epoch 1, unread
    let late0 = x2.id;
    let offer2 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc2), .. } = w.receive(&offer2.id, &offer2.frame, &mut rng()).unwrap() else { panic!() };
    a.receive(&acc2.id, &acc2.frame, &mut rng()).unwrap();
    assert_eq!(a.epoch(), 2);
    assert!(a.poll_ids(4).contains(&x3.id), "epoch 1 kept as the previous epoch");
    assert!(!a.poll_ids(64).contains(&late0));
}

#[test]
fn request_sealed_before_switch_survives_new_epoch_read_first() {
    // A offers; W accepts; A seals a request in epoch 0, then reads the
    // accept and sends a frame of epoch 1. W reads the epoch-1 frame first.
    let (pa, pw) = pair(31);
    let (mut a, mut w) = (pa.session, pw.session);
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    let (rid, req) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    assert_eq!(a.epoch(), 1);
    let later = a.seal(0x7F, b"").unwrap();
    assert!(w.receive(&later.id, &later.frame, &mut rng()).is_err_and(|e| e == Error::Malformed("unknown message type")));
    let mut w = Session::from_bytes(&w.to_v6()).unwrap(); // kept epoch survives a save
    match w.receive(&req.id, &req.frame, &mut rng()) {
        Ok(Event::PaymentRequest { request_id, .. }) => assert_eq!(request_id, rid),
        other => panic!("request sealed before the switch was lost: {:?}", other.err()),
    }
}

#[test]
fn session_survives_save_and_restore() {
    let (pa, pw) = pair(30);
    let (mut a, w) = (pa.session, pw.session);
    let (rid, f) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    // restore both sides mid-flight: pending request and outstanding rekey
    let mut a = Session::from_bytes(&a.to_v6()).unwrap();
    let mut w = Session::from_bytes(&w.to_v6()).unwrap();
    assert_eq!(a.pending_requests(), &[rid]);
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    let mut w = Session::from_bytes(&w.to_v6()).unwrap(); // with a previous epoch
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    let res = w.send_result(&broadcast(rid)).unwrap();
    assert_eq!(a.receive(&res.id, &res.frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(rid)));
    // identical bytes after a round trip
    let bytes = a.to_v6();
    assert_eq!(Session::from_bytes(&bytes).unwrap().to_v6(), bytes);
    // truncated, trailing, bad version, bad flag
    assert!(Session::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    let mut t = bytes.clone();
    t.push(0);
    assert!(Session::from_bytes(&t).is_err());
    let mut v = bytes.clone();
    v[0] = 7;
    assert!(Session::from_bytes(&v).is_err());
    v[0] = 0;
    assert!(Session::from_bytes(&v).is_err());
    let mut fl = bytes.clone();
    fl[2] = 2; // revoked flag
    assert!(Session::from_bytes(&fl).is_err());
    // revoked state survives
    let r = w.revoke().unwrap();
    let _ = r;
    let w2 = Session::from_bytes(&w.to_v6()).unwrap();
    assert!(w2.is_revoked());
}


// ------------------------------------------------------------ queries (§6.4, §6.5)

use crate::messages::{RequestState, RequestStatusAnswer, TxState, TxStatus, TxStatusAnswer};
use crate::session::{MAX_QUERIES, T_REQUEST_STATUS_ANSWER, T_REQUEST_STATUS_QUERY, T_TX_STATUS_ANSWER, T_TX_STATUS_QUERY};

fn rs(query_id: [u8; 16], request_id: [u8; 16], state: RequestState, txid: u8, height: u32) -> RequestStatusAnswer {
    RequestStatusAnswer { query_id, request_id, state, txid: [txid; 32], height, swap: None }
}

/// Request, result delivered, then the status asked twice: the wallet's
/// record moved from broadcast to mined.
#[test]
fn request_status_after_a_delivered_result() {
    let (pa, pw) = pair(40);
    let (mut a, mut w) = (pa.session, pw.session);
    let (rid, f) = a.request_payment(&[spec(1, 1000)], 0, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let r = w.send_result(&broadcast(rid)).unwrap();
    a.receive(&r.id, &r.frame, &mut rng()).unwrap();
    for (state, height) in [(RequestState::Broadcast, 0), (RequestState::Mined, 2_000_001)] {
        let (qid, q) = a.query_request_status(rid, &mut rng()).unwrap();
        assert_eq!(a.pending_queries().len(), 1);
        let Event::RequestStatusQuery(got) = w.receive(&q.id, &q.frame, &mut rng()).unwrap() else { panic!() };
        assert_eq!((got.query_id, got.request_id), (qid, rid));
        let ans = rs(qid, rid, state, 0xAB, height);
        let out = w.answer_request_status(&ans).unwrap();
        assert_eq!(w.answer_request_status(&ans).err(), Some(Error::UnknownQuery), "answered twice");
        assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::RequestStatus(ans.clone()));
        assert!(a.pending_queries().is_empty());
        // the same answer sealed again by a wallet that skips its own check
        let again = w.seal(T_REQUEST_STATUS_ANSWER, &ans.encode(false).unwrap()).unwrap();
        assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).err(), Some(Error::UnknownQuery), "second answer");
    }
}

/// The result frame is lost; the query still recovers the outcome.
#[test]
fn request_status_after_a_lost_result() {
    let (pa, pw) = pair(41);
    let (mut a, mut w) = (pa.session, pw.session);
    let (rid, f) = a.request_payment(&[spec(1, 1000)], 0, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let res = PaymentResult { request_id: rid, status: ResultStatus::BuiltUnsent, txid: [0xCD; 32], reason: String::new() };
    let _lost = w.send_result(&res).unwrap();
    assert_eq!(a.pending_requests(), &[rid], "still pending at the app");
    let (qid, q) = a.query_request_status(rid, &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    let ans = rs(qid, rid, RequestState::Expired, 0xCD, 0);
    let out = w.answer_request_status(&ans).unwrap();
    assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::RequestStatus(ans));
}

/// Unknown only for an id this session never received, and it is final:
/// the request is refused if it arrives afterwards.
#[test]
fn unknown_is_final_and_never_for_a_received_request() {
    let (pa, pw) = pair(42);
    let (mut a, mut w) = (pa.session, pw.session);
    // received and unanswered
    let (rid, f) = a.request_payment(&[spec(1, 1000)], 0, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let (qid, q) = a.query_request_status(rid, &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    let refused = Some(Error::State("unknown for a request this session received"));
    assert_eq!(w.answer_request_status(&rs(qid, rid, RequestState::Unknown, 0, 0)).err(), refused);
    // variant: received and already answered (no longer pending)
    let r = w.send_result(&broadcast(rid)).unwrap();
    a.receive(&r.id, &r.frame, &mut rng()).unwrap();
    assert_eq!(w.answer_request_status(&rs(qid, rid, RequestState::Unknown, 0, 0)).err(), refused);
    // in doubt the wallet answers built, not sent
    let out = w.answer_request_status(&rs(qid, rid, RequestState::BuiltUnsent, 0, 0)).unwrap();
    assert!(matches!(a.receive(&out.id, &out.frame, &mut rng()), Ok(Event::RequestStatus(_))));
    // honest: a request still in the mailbox is asked about first
    let mut ra = Seeded([50; 32], 0);
    let (late_rid, late) = a.request_payment(&[spec(2, 1000)], 0, &mut ra).unwrap();
    assert_ne!(late_rid, rid);
    let (qid, q) = a.query_request_status(late_rid, &mut ra).unwrap();
    assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()), Ok(Event::RequestStatusQuery(_))));
    let out = w.answer_request_status(&rs(qid, late_rid, RequestState::Unknown, 0, 0)).unwrap();
    assert!(matches!(a.receive(&out.id, &out.frame, &mut rng()), Ok(Event::RequestStatus(_))));
    // the request arriving afterwards is never shown
    assert_eq!(w.receive(&late.id, &late.frame, &mut rng()).err(), Some(Error::Malformed("duplicate request id")));
    assert!(w.pending_requests().is_empty());
}

#[test]
fn tx_status_round_trip_and_matching() {
    let (pa, pw) = pair(43);
    let (mut a, mut w) = (pa.session, pw.session);
    let txids = [[1u8; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
    let (qid, q) = a.query_tx_status(&txids, &mut rng()).unwrap();
    let Event::TxStatusQuery(got) = w.receive(&q.id, &q.frame, &mut rng()).unwrap() else { panic!() };
    assert_eq!(got.txids, txids);
    let e = |t: [u8; 32], state, height, received_zat| TxStatus { txid: t, state, height, received_zat };
    let entries = vec![
        e(txids[0], TxState::Mined, 2_000_000, 150_000),
        e(txids[1], TxState::Waiting, 0, 0),
        e(txids[2], TxState::Expired, 0, 0),
        e(txids[3], TxState::Absent, 0, 0),
        e(txids[4], TxState::Unread, 0, 0),
    ];
    // refused by the wallet's own side: reordered, short, and a request answer to a tx query
    let mut swapped = entries.clone();
    swapped.swap(0, 1);
    let mismatch = Some(Error::Malformed("answer does not match its query"));
    assert_eq!(w.answer_tx_status(&TxStatusAnswer { query_id: qid, entries: swapped.clone() }).err(), mismatch);
    assert_eq!(w.answer_tx_status(&TxStatusAnswer { query_id: qid, entries: entries[..4].to_vec() }).err(), mismatch);
    assert_eq!(w.answer_request_status(&rs(qid, [0; 16], RequestState::Unknown, 0, 0)).err(), mismatch);
    assert_eq!(w.answer_tx_status(&TxStatusAnswer { query_id: [9; 16], entries: entries.clone() }).err(), Some(Error::UnknownQuery));
    // and by the app, from a wallet that skips its check
    let bad = w.seal(T_TX_STATUS_ANSWER, &TxStatusAnswer { query_id: qid, entries: swapped }.encode().unwrap()).unwrap();
    assert_eq!(a.receive(&bad.id, &bad.frame, &mut rng()).err(), mismatch);
    let wrong_kind = w.seal(T_REQUEST_STATUS_ANSWER, &rs(qid, [0; 16], RequestState::Unknown, 0, 0).encode(false).unwrap()).unwrap();
    assert_eq!(a.receive(&wrong_kind.id, &wrong_kind.frame, &mut rng()).err(), mismatch);
    assert_eq!(a.pending_queries().len(), 1, "refused answers leave the query open");
    // honest
    let ans = TxStatusAnswer { query_id: qid, entries };
    let out = w.answer_tx_status(&ans).unwrap();
    assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::TxStatus(ans));
    assert!(a.pending_queries().is_empty());
}

#[test]
fn request_status_answer_must_name_the_queried_request() {
    let (pa, pw) = pair(44);
    let (mut a, mut w) = (pa.session, pw.session);
    let (asked, _lost) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    let (qid, q) = a.query_request_status(asked, &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    let mismatch = Some(Error::Malformed("answer does not match its query"));
    assert_eq!(w.answer_request_status(&rs(qid, [8; 16], RequestState::Unknown, 0, 0)).err(), mismatch);
    let bad = w.seal(T_REQUEST_STATUS_ANSWER, &rs(qid, [8; 16], RequestState::Unknown, 0, 0).encode(false).unwrap()).unwrap();
    assert_eq!(a.receive(&bad.id, &bad.frame, &mut rng()).err(), mismatch);
    let tx_kind = w.seal(T_TX_STATUS_ANSWER, &TxStatusAnswer {
        query_id: qid,
        entries: vec![TxStatus { txid: [1; 32], state: TxState::Absent, height: 0, received_zat: 0 }],
    }.encode().unwrap()).unwrap();
    assert_eq!(a.receive(&tx_kind.id, &tx_kind.frame, &mut rng()).err(), mismatch);
    let ok = w.answer_request_status(&rs(qid, asked, RequestState::Unknown, 0, 0)).unwrap();
    assert!(matches!(a.receive(&ok.id, &ok.frame, &mut rng()), Ok(Event::RequestStatus(_))));
}

/// Queries go only to a wallet that declared `queries`, checked on both sides.
#[test]
fn queries_need_the_wallet_capability_on_both_sides() {
    let (pa, pw) = pair(45);
    let (mut a, mut w) = (pa.session, pw.session);
    a.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT | CAP_NU63;
    w.wallet_hello_mut_for_test().caps = CAP_MULTI_RECIPIENT | CAP_NU63;
    assert_eq!(a.query_request_status([1; 16], &mut rng()).err(), Some(Error::QueriesUnsupported));
    assert_eq!(a.query_tx_status(&[[1; 32]], &mut rng()).err(), Some(Error::QueriesUnsupported));
    assert!(a.pending_queries().is_empty());
    // an app that skips its check is refused by the wallet
    let rq = crate::messages::RequestStatusQuery { query_id: [2; 16], request_id: [1; 16] }.encode();
    let f = a.seal(T_REQUEST_STATUS_QUERY, &rq).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::QueriesUnsupported));
    let tq = crate::messages::TxStatusQuery { query_id: [3; 16], txids: vec![[1; 32]] }.encode().unwrap();
    let f = a.seal(T_TX_STATUS_QUERY, &tq).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::QueriesUnsupported));
    assert!(w.pending_queries().is_empty());
    // honest: payments still work without the capability
    let (_, f) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
    // and once declared, the same query is accepted
    w.wallet_hello_mut_for_test().caps |= CAP_QUERIES;
    let f = a.seal(T_REQUEST_STATUS_QUERY, &rq).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::RequestStatusQuery(_))));
}

#[test]
fn query_directions_and_duplicates() {
    let (pa, pw) = pair(46);
    let (mut a, mut w) = (pa.session, pw.session);
    assert_eq!(w.query_request_status([1; 16], &mut rng()).err(), Some(Error::WrongDirection));
    assert_eq!(w.query_tx_status(&[[1; 32]], &mut rng()).err(), Some(Error::WrongDirection));
    assert_eq!(a.answer_request_status(&rs([1; 16], [1; 16], RequestState::Unknown, 0, 0)).err(), Some(Error::WrongDirection));
    // a query sent the wrong way, and an answer sent the wrong way
    let rq = crate::messages::RequestStatusQuery { query_id: [2; 16], request_id: [1; 16] }.encode();
    let f = w.seal(T_REQUEST_STATUS_QUERY, &rq).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::WrongDirection));
    let f = a.seal(T_REQUEST_STATUS_ANSWER, &rs([2; 16], [1; 16], RequestState::Unknown, 0, 0).encode(false).unwrap()).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::WrongDirection));
    // the same query id twice while open
    let f1 = a.seal(T_REQUEST_STATUS_QUERY, &rq).unwrap();
    let f2 = a.seal(T_REQUEST_STATUS_QUERY, &rq).unwrap();
    assert!(matches!(w.receive(&f1.id, &f1.frame, &mut rng()), Ok(Event::RequestStatusQuery(_))));
    assert_eq!(w.receive(&f2.id, &f2.frame, &mut rng()).err(), Some(Error::Malformed("duplicate query id")));
}

/// At most MAX_QUERIES open; the oldest is forgotten, and its late answer refused.
#[test]
fn open_queries_are_capped() {
    let (pa, pw) = pair(47);
    let (mut a, mut w) = (pa.session, pw.session);
    let mut ra = Seeded([48; 32], 0);
    let rids: Vec<[u8; 16]> = (0..=MAX_QUERIES).map(|_| a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap().0).collect();
    let sent: Vec<_> = rids.iter().map(|r| a.query_request_status(*r, &mut ra).unwrap()).collect();
    assert_eq!(a.pending_queries().len(), MAX_QUERIES, "app holds at most MAX_QUERIES");
    for (_, q) in &sent {
        w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    }
    assert_eq!(w.pending_queries().len(), MAX_QUERIES, "wallet holds at most MAX_QUERIES");
    // the wallet forgot the oldest too
    assert_eq!(w.answer_request_status(&rs(sent[0].0, [0; 16], RequestState::Unknown, 0, 0)).err(), Some(Error::UnknownQuery));
    // a late answer to the oldest is refused by the app
    let late = w.seal(T_REQUEST_STATUS_ANSWER, &rs(sent[0].0, [0; 16], RequestState::Unknown, 0, 0).encode(false).unwrap()).unwrap();
    assert_eq!(a.receive(&late.id, &late.frame, &mut rng()).err(), Some(Error::UnknownQuery));
    // the newest is answered
    let (qid, _) = sent[MAX_QUERIES];
    let ok = w.answer_request_status(&rs(qid, rids[MAX_QUERIES], RequestState::Unknown, 0, 0)).unwrap();
    assert!(matches!(a.receive(&ok.id, &ok.frame, &mut rng()), Ok(Event::RequestStatus(_))));
}

/// Open queries survive a save and restore; a version-1 blob still reads.
#[test]
fn queries_survive_save_and_restore() {
    let (pa, pw) = pair(49);
    let (mut a, mut w) = (pa.session, pw.session);
    let v1_app = a.to_v6();
    let mut ra = Seeded([51; 32], 0);
    let (r5, _lost) = a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap();
    let (q1, f1) = a.query_request_status(r5, &mut ra).unwrap();
    let (q2, f2) = a.query_tx_status(&[[6; 32], [7; 32]], &mut ra).unwrap();
    w.receive(&f1.id, &f1.frame, &mut rng()).unwrap();
    w.receive(&f2.id, &f2.frame, &mut rng()).unwrap();
    let mut a = Session::from_bytes(&a.to_v6()).unwrap();
    let mut w = Session::from_bytes(&w.to_v6()).unwrap();
    assert_eq!(a.pending_queries(), w.pending_queries());
    assert_eq!(a.pending_queries().len(), 2);
    let ans = TxStatusAnswer {
        query_id: q2,
        entries: vec![
            TxStatus { txid: [6; 32], state: TxState::Unread, height: 0, received_zat: 0 },
            TxStatus { txid: [7; 32], state: TxState::Unread, height: 0, received_zat: 0 },
        ],
    };
    let out = w.answer_tx_status(&ans).unwrap();
    assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::TxStatus(ans));
    let out = w.answer_request_status(&rs(q1, r5, RequestState::Unknown, 0, 0)).unwrap();
    assert!(matches!(a.receive(&out.id, &out.frame, &mut rng()), Ok(Event::RequestStatus(_))));
    // version 1: the same layout without the trailing query count
    let v3_app = as_v3(&v1_app);
    assert_eq!(&v3_app[v3_app.len() - 2..], &[0, 0]);
    let mut v1 = v3_app[..v3_app.len() - 2].to_vec();
    v1[0] = 1;
    let back = Session::from_bytes(&v1).unwrap();
    assert!(back.pending_queries().is_empty());
    let mut want = v3_app.clone();
    want[0] = 6;
    want.extend_from_slice(&[0, 0, 0]); // no code key, no offer time, no sent accept
    assert_eq!(back.to_v6(), want);
    // a version-2 or version-3 blob without its query count is refused
    for v in [2, 3] {
        let mut cut = v3_app[..v3_app.len() - 2].to_vec();
        cut[0] = v;
        assert!(Session::from_bytes(&cut).is_err());
    }
}


// ------------------------------------------------------------ same-session rule (§6.4)

/// `sent_request` is false for a request sealed by a state that was not
/// saved: restored from the bytes saved before the seal, the session never
/// sent it. True for one sealed after the save, pending or answered.
#[test]
fn sent_request_is_false_for_a_request_sealed_from_an_unsaved_state() {
    let mut ids = Seeded([0x78; 32], 0);
    let (pa, pw) = pair(63);
    let (mut a, mut w) = (pa.session, pw.session);
    let saved = a.to_v6();
    let (unsaved, _) = a.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    assert_eq!(a.sent_request(&unsaved), Ok(true), "pending in the live state");
    let mut restored = Session::from_bytes(&saved).unwrap();
    assert_eq!(restored.sent_request(&unsaved), Ok(false), "sealed from an unsaved state");
    assert_eq!(restored.sent_request(&[0x5a; 16]), Ok(false), "never sent");
    // honest: sealed after the save, then restored: pending
    let (kept, f) = restored.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    let again = Session::from_bytes(&restored.to_v6()).unwrap();
    assert_eq!(again.sent_request(&kept), Ok(true));
    // honest: answered, still known
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let r = w.send_result(&broadcast(kept)).unwrap();
    restored.receive(&r.id, &r.frame, &mut rng()).unwrap();
    assert!(restored.pending_requests().is_empty());
    assert_eq!(restored.sent_request(&kept), Ok(true), "answered and in the seen list");
    // a wallet is refused
    assert_eq!(w.sent_request(&kept), Err(Error::WrongDirection));
}

/// An app asks only about requests it sent in this session: not an id it
/// never sent, not one sent in an earlier session or to another wallet.
#[test]
fn request_status_only_for_requests_sent_in_this_session() {
    let mut ids = Seeded([0x77; 32], 0);
    let (pa, pw) = pair(60);
    let (mut a, mut w) = (pa.session, pw.session);
    let before = a.to_v6();
    // original: an id this session never sent
    assert_eq!(a.query_request_status([0x5a; 16], &mut rng()).err(), Some(Error::UnknownRequest));
    assert_eq!(a.to_v6(), before, "a refused query seals nothing and opens nothing");
    // variant: a request sent in an earlier session, before a revoke and a new pairing
    let (old_rid, f) = a.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let _ = a.revoke().unwrap();
    let (pa2, pw2) = pair(61);
    let mut a2 = pa2.session;
    assert_eq!(a2.query_request_status(old_rid, &mut rng()).err(), Some(Error::UnknownRequest));
    // variant: a request this app sent to another wallet in a concurrent session
    let (pa3, _) = pair(62);
    let mut a3 = pa3.session;
    let (other_rid, _) = a3.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    assert_eq!(a2.query_request_status(other_rid, &mut rng()).err(), Some(Error::UnknownRequest));
    // honest: sent and lost in the mailbox, sent and answered, and after a restore
    let (lost, _never_delivered) = a2.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    assert!(a2.query_request_status(lost, &mut rng()).is_ok());
    let mut w2 = pw2.session;
    let (done, f) = a2.request_payment(&[spec(2, 10)], 0, &mut ids).unwrap();
    let Ok(Event::PaymentRequest { .. }) = w2.receive(&f.id, &f.frame, &mut rng()) else { panic!() };
    let r = w2.send_result(&broadcast(done)).unwrap();
    a2.receive(&r.id, &r.frame, &mut rng()).unwrap();
    assert!(!a2.pending_requests().contains(&done));
    let mut a2 = Session::from_bytes(&a2.to_v6()).unwrap();
    assert!(a2.query_request_status(done, &mut rng()).is_ok());
    assert!(a2.query_request_status(lost, &mut rng()).is_ok());
    assert_eq!(a2.query_request_status(old_rid, &mut rng()).err(), Some(Error::UnknownRequest));
    // the tx query has no such rule
    assert!(a2.query_tx_status(&[[1; 32]], &mut rng()).is_ok());
}

/// The record of sent ids holds SEEN_CAP; an answered request older than
/// that is refused, a request still without a result is not.
#[test]
fn sent_record_is_bounded_and_refuses_past_the_bound() {
    use crate::session::SEEN_CAP;
    let (pa, pw) = pair(63);
    let (mut a, mut w) = (pa.session, pw.session);
    let mut ra = Seeded([64; 32], 0);
    let (answered, f) = a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let r = w.send_result(&broadcast(answered)).unwrap();
    a.receive(&r.id, &r.frame, &mut rng()).unwrap();
    let (pending, _) = a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap();
    for _ in 0..SEEN_CAP - 2 {
        a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap();
    }
    // exactly SEEN_CAP sent: both still known
    assert!(a.query_request_status(answered, &mut ra).is_ok());
    a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap();
    // one past the bound: the answered one is forgotten and refused
    assert_eq!(a.query_request_status(answered, &mut ra).err(), Some(Error::UnknownRequest));
    // pending is now at its cap; one later request answered frees a slot
    let last = *a.pending_requests().last().unwrap();
    a.pending.retain(|r| *r != last);
    a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap();
    // `pending` has left the record too, but has no result: still asked about
    assert!(a.query_request_status(pending, &mut ra).is_ok());
}

/// A version 1 or 2 app state kept no sent ids: its pending requests become
/// the record, and an answered request from before the upgrade is refused.
/// Version 6 bytes of a session with a code key, no offer time, no sent
/// accept and no previous epoch, cut back to the version 3 layout.
fn as_v3(v6: &[u8]) -> Vec<u8> {
    let v6 = &prev_as_v5(v6, &[0x5A; 32])[..];
    let n = v6.len();
    assert_eq!((v6[0], v6[n - 35], v6[n - 2], v6[n - 1]), (6, 1, 0, 0), "code key, no offer time, no sent accept");
    let mut v3 = v6[..n - 35].to_vec();
    v3[0] = 3;
    v3
}

/// Offset of the previous epoch flag in a state: after version, role,
/// revoked and the current epoch (e 4, root 32, two chains of 72, skipped
/// count 2 + 48 each).
fn prev_flag_at(state: &[u8]) -> usize {
    let k = u16::from_be_bytes([state[3 + 180], state[3 + 181]]) as usize;
    3 + 182 + 48 * k
}

/// Version 6 bytes with the previous epoch, if any, rewritten in the
/// version 5 layout: `root` put back after its number, and a send chain of
/// zeros where it has none. The version byte is left as it is.
fn prev_as_v5(v6: &[u8], root: &[u8; 32]) -> Vec<u8> {
    let at = prev_flag_at(v6);
    if v6[at] == 0 {
        return v6.to_vec();
    }
    let send_flag = at + 1 + 4;
    let mut out = v6[..send_flag].to_vec();
    out.extend_from_slice(root);
    let rest = match v6[send_flag] {
        1 => &v6[send_flag + 1..],
        0 => {
            out.extend_from_slice(&[0; 72]);
            &v6[send_flag + 1..]
        }
        _ => panic!("send flag"),
    };
    out.extend_from_slice(rest);
    out
}

#[test]
fn older_app_state_starts_its_sent_record_from_pending() {
    let mut ids = Seeded([0x77; 32], 0);
    let (pa, pw) = pair(65);
    let (mut a, mut w) = (pa.session, pw.session);
    let (done, f) = a.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let r = w.send_result(&broadcast(done)).unwrap();
    a.receive(&r.id, &r.frame, &mut rng()).unwrap();
    let (pending, fp) = a.request_payment(&[spec(2, 10)], 0, &mut ids).unwrap();
    w.receive(&fp.id, &fp.frame, &mut rng()).unwrap();
    let w_saved = w.to_v6();
    a.clear_seen_for_test();
    let v3 = as_v3(&a.to_v6());
    assert_eq!(v3[0], 3);
    assert_eq!(&v3[v3.len() - 2..], &[0, 0], "no open queries");
    let mut v2 = v3.clone();
    v2[0] = 2;
    let mut v1 = v3[..v3.len() - 2].to_vec();
    v1[0] = 1;
    for old in [v2, v1] {
        let mut back = Session::from_bytes(&old).unwrap();
        assert_eq!(back.pending_requests(), &[pending]);
        assert_eq!(back.query_request_status(done, &mut rng()).err(), Some(Error::UnknownRequest));
        assert!(back.query_request_status(pending, &mut rng()).is_ok());
        // once its result arrives it is no longer pending, and still asked about
        let mut wc = Session::from_bytes(&w_saved).unwrap();
        let r = wc.send_result(&broadcast(pending)).unwrap();
        back.receive(&r.id, &r.frame, &mut rng()).unwrap();
        assert!(back.pending_requests().is_empty());
        let mut back = Session::from_bytes(&back.to_v6()).unwrap();
        assert_eq!(back.to_v6()[0], 6, "written back as version 6");
        assert!(back.query_request_status(pending, &mut rng()).is_ok());
    }
    // a version-3 blob is taken as it is: an empty record stays empty
    let mut back = Session::from_bytes(&v3).unwrap();
    assert!(back.query_request_status(done, &mut rng()).is_err());
    assert!(back.query_request_status(pending, &mut rng()).is_ok(), "pending is asked about without the record");
    // a wallet's received ids are carried across versions unchanged
    let wb = as_v3(&w.to_v6());
    let mut w2b = wb.clone();
    w2b[0] = 2;
    let mut w2 = Session::from_bytes(&w2b).unwrap();
    // written back as version 6 with no code key, offer time or sent accept
    let mut want = wb.clone();
    want[0] = 6;
    want.extend_from_slice(&[0, 0, 0]);
    assert_eq!(w2.to_v6(), want);
    assert_eq!(w2.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Crypto));
}

// ------------------------------------------------------------ a frame fetched twice (§3)

/// A reader that crashed after the session consumed a frame and before the
/// directory deleted it can feed the same frame again. Every type is
/// refused, with the session bytes unchanged and no second event, both live
/// and after a restore.
#[test]
fn a_frame_received_twice_is_refused_and_changes_nothing() {
    let mut ids = Seeded([0x77; 32], 0);
    let (pa, pw) = pair(66);
    let (mut a, mut w) = (pa.session, pw.session);
    let twice = |s: &mut Session, f: &crate::Outgoing| {
        let saved = s.to_v6();
        assert_eq!(s.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Crypto));
        assert_eq!(s.to_v6(), saved);
        let mut restored = Session::from_bytes(&saved).unwrap();
        assert_eq!(restored.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Crypto));
        assert_eq!(restored.to_v6(), saved);
    };
    // request at the wallet
    let (rid, f) = a.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
    twice(&mut w, &f);
    assert_eq!(w.pending_requests(), &[rid], "one request, not two");
    // query at the wallet
    let (_, q) = a.query_request_status(rid, &mut rng()).unwrap();
    assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()), Ok(Event::RequestStatusQuery(_))));
    twice(&mut w, &q);
    assert_eq!(w.pending_queries().len(), 1);
    // result at the app
    let r = w.send_result(&broadcast(rid)).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(rid)));
    twice(&mut a, &r);
    // a frame skipped over, then delivered, then delivered again
    let (_, f1) = a.request_payment(&[spec(1, 11)], 0, &mut ids).unwrap();
    let (_, f2) = a.request_payment(&[spec(1, 12)], 0, &mut ids).unwrap();
    assert!(w.receive(&f2.id, &f2.frame, &mut rng()).is_ok());
    assert!(w.receive(&f1.id, &f1.frame, &mut rng()).is_ok());
    twice(&mut w, &f1);
    twice(&mut w, &f2);
    // rekey offer and accept
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), epoch: 1 } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    twice(&mut w, &offer);
    assert_eq!(w.epoch(), 1);
    assert!(matches!(a.receive(&acc.id, &acc.frame, &mut rng()), Ok(Event::Rekeyed { epoch: 1, reply: None })));
    twice(&mut a, &acc);
    assert_eq!(a.epoch(), 1);
    // honest: the next frame in the new epoch still arrives
    let (_, f3) = a.request_payment(&[spec(1, 13)], 0, &mut ids).unwrap();
    assert!(matches!(w.receive(&f3.id, &f3.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
}


// ------------------------------------------------------------ max_payments (§6.1, §6.2)

use crate::messages::CAP_MAX_PAYMENTS;

fn limited(max: u16) -> WalletHello {
    WalletHello { caps: wh().caps | CAP_MAX_PAYMENTS, max_payments: max, ..wh() }
}

/// A raw request frame, as an app that skips its own checks would seal it.
fn raw_request(a: &mut Session, rid: [u8; 16], uri: &str) -> crate::Outgoing {
    let mut body = rid.to_vec();
    body.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    body.extend_from_slice(uri.as_bytes());
    a.seal(T_PAYMENT_REQUEST, &body).unwrap()
}

#[test]
fn max_payments_refused_over_the_limit_on_both_sides() {
    let (pa, pw) = pair(70);
    let mut ids = Seeded([0x70; 32], 0);
    let (mut a, mut w) = (pa.session, pw.session);
    *a.wallet_hello_mut_for_test() = limited(2);
    *w.wallet_hello_mut_for_test() = limited(2);
    let three = [spec(1, 10), spec(2, 10), spec(3, 10)];
    // original: the app builds one request of 3 for a wallet that takes 2
    let before = a.to_v6();
    assert_eq!(a.request_payment(&three, 0, &mut rng()).err(), Some(Error::TooManyPayments { max: 2 }));
    assert_eq!(a.to_v6(), before, "a refused request seals nothing");
    // honest: exactly the limit, and under it, pass both sides
    for n in [2usize, 1] {
        let (rid, f) = a.request_payment(&three[..n], 0, &mut ids).unwrap();
        let r = w.receive(&f.id, &f.frame, &mut rng());
        let Ok(Event::PaymentRequest { payments, .. }) = r else { panic!("{r:?}") };
        assert_eq!(payments.len(), n);
        w.send_result(&broadcast(rid)).unwrap();
    }
    // variant: an app that skips its check is refused by the wallet on receipt
    let uri = crate::payment::build_request(&three, Network::Test, 1_000_000, true, true, 0).unwrap();
    let f = raw_request(&mut a, [9; 16], &uri);
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::TooManyPayments { max: 2 }));
    assert!(w.pending_requests().is_empty(), "nothing recorded for a refused request");
    // no declared limit: 3 pass
    *a.wallet_hello_mut_for_test() = wh();
    *w.wallet_hello_mut_for_test() = wh();
    let (_, f) = a.request_payment(&three, 0, &mut ids).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
}

#[test]
fn max_payments_crosses_the_handshake_and_a_restore() {
    let mut ra = Seeded([71; 32], 0);
    let (mut app, m0) = AppPairing::new(&route(), ah(), NOW, 120, &mut ra).unwrap();
    let mut w = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW, limited(40)).unwrap();
    let m1 = w.on_msg0(&m0.frame, NOW, &mut Seeded([72; 32], 0)).unwrap();
    let (pa, _) = app.on_msg1(&m1.frame, NOW, &mut ra).unwrap();
    assert_eq!(pa.peer_hello.max_payments(), 40);
    let a = Session::from_bytes(&pa.session.to_v6()).unwrap();
    assert_eq!(a.wallet_hello().max_payments(), 40);
}

// ------------------------------------------------------------ request code (§6.2.1)

#[test]
fn request_code_agrees_across_the_session_and_nowhere_else() {
    let (pa, pw) = pair(73);
    let (mut a, mut w) = (pa.session, pw.session);
    let (rid, f) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    let code = a.request_code(&rid).unwrap();
    assert_eq!(code.len(), 4);
    assert!(code.bytes().all(|c| crate::session::REQUEST_CODE_ALPHABET.contains(&c)), "{code}");
    let Ok(Event::PaymentRequest { request_id, .. }) = w.receive(&f.id, &f.frame, &mut rng()) else { panic!() };
    assert_eq!(w.request_code(&request_id).unwrap(), code, "same code on both screens");
    // another request id, and the same id in another session, differ
    let mut other = rid;
    other[15] ^= 1;
    assert_ne!(a.request_code(&other).unwrap(), code);
    let (pa2, _) = pair(74);
    assert_ne!(pa2.session.request_code(&rid).unwrap(), code);
    // stable across a rekey and a restore
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let Ok(Event::Rekeyed { reply: Some(acc), .. }) = w.receive(&offer.id, &offer.frame, &mut rng()) else { panic!() };
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    let a = Session::from_bytes(&a.to_v6()).unwrap();
    assert_eq!(a.request_code(&rid).unwrap(), code);
    assert_eq!(w.request_code(&rid).unwrap(), code);
    // refused after revoke, and for a session restored from version 3
    assert_eq!(as_v3_session(&a).request_code(&rid).err(), Some(Error::State("session restored without a request code key")));
    let _ = w.revoke().unwrap();
    assert_eq!(w.request_code(&rid).err(), Some(Error::Revoked));
}

fn as_v3_session(s: &Session) -> Session {
    Session::from_bytes(&as_v3(&s.to_v6())).unwrap()
}

/// The symbols are the top 20 bits of the HKDF output, 5 bits each, most
/// significant first (§6.2.1): a key and id whose output is known by hand.
#[test]
fn request_code_bit_layout() {
    let key = [7u8; 32];
    let rid = [9u8; 16];
    let out = crate::crypto::hkdf::<3>(&key, &rid, b"zeconnect/v1/request-code");
    let v = (u32::from(out[0]) << 16 | u32::from(out[1]) << 8 | u32::from(out[2])) >> 4;
    let want: String = [(v >> 15) & 31, (v >> 10) & 31, (v >> 5) & 31, v & 31]
        .iter()
        .map(|&i| crate::session::REQUEST_CODE_ALPHABET[i as usize] as char)
        .collect();
    assert_eq!(crate::session::request_code(&key, &rid), want);
    // all 32 symbols reachable: 4096 ids cover every symbol in every position
    let mut seen = [[false; 32]; 4];
    for k in 0u16..4096 {
        let mut id = [0u8; 16];
        id[..2].copy_from_slice(&k.to_be_bytes());
        for (p, c) in crate::session::request_code(&key, &id).bytes().enumerate() {
            seen[p][crate::session::REQUEST_CODE_ALPHABET.iter().position(|&x| x == c).unwrap()] = true;
        }
    }
    assert!(seen.iter().all(|p| p.iter().all(|&b| b)));
}

// ------------------------------------------------------------ re-sent rekey offer (§5.3)

use crate::session::REKEY_RESEND_SECS;

/// Entropy unlike `rng()`, so a re-send that drew a fresh key would differ
/// from the first copy.
fn other_rng() -> Seeded {
    Seeded([0xEE; 32], 0)
}

/// The wallet's offer expires unread and the app's offer loses the tie.
/// Without a re-send neither side ever rekeys; with it the wallet sends the
/// same key again after REKEY_RESEND_SECS and the app accepts it.
#[test]
fn lost_wallet_offer_is_sent_again_and_ends_the_deadlock() {
    let (pa, pw) = pair(80);
    let (mut a, mut w) = (pa.session, pw.session);
    let lost = w.start_rekey(NOW, &mut rng()).unwrap();
    let oa = a.start_rekey(NOW, &mut rng()).unwrap();
    assert_eq!(w.receive(&oa.id, &oa.frame, &mut rng()).unwrap(), Event::Ignored);
    // before the bound: not due, and refused
    assert!(!w.rekey_due(NOW + REKEY_RESEND_SECS - 1));
    assert_eq!(w.start_rekey(NOW + REKEY_RESEND_SECS - 1, &mut rng()).err(), Some(Error::State("rekey already offered")));
    // at the bound: due, and the same public key goes out in a new frame
    assert!(w.rekey_due(NOW + REKEY_RESEND_SECS));
    let again = w.start_rekey(NOW + REKEY_RESEND_SECS, &mut Seeded([0xEE; 32], 0)).unwrap();
    assert_ne!(again.id, lost.id);
    assert!(!w.rekey_due(NOW + REKEY_RESEND_SECS), "the bound restarts at the re-send");
    let Event::Rekeyed { epoch: 1, reply: Some(acc) } = a.receive(&again.id, &again.frame, &mut rng()).unwrap() else {
        panic!()
    };
    assert_eq!(w.receive(&acc.id, &acc.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
    // the lost first copy, if a directory kept it after all, opens under the
    // previous epoch and is ignored, or no longer opens once that is gone
    let r = a.receive(&lost.id, &lost.frame, &mut rng());
    assert!(matches!(r, Ok(Event::Ignored) | Err(Error::Crypto)), "{r:?}");
    assert_eq!((a.epoch(), w.epoch()), (1, 1));
}

/// Both copies reach the peer. The first is accepted; the second carries
/// the key just accepted, so the accepter sends its accept again. The
/// offerer takes whichever accept it opens first and ignores the other.
#[test]
fn both_copies_of_a_re_sent_offer_arrive() {
    for first_copy_first in [true, false] {
        for accept_first in [true, false] {
            let (pa, pw) = pair(81);
            let (mut a, mut w) = (pa.session, pw.session);
            let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
            let c2 = a.start_rekey(NOW + REKEY_RESEND_SECS, &mut other_rng()).unwrap();
            let (x, y) = if first_copy_first { (&c1, &c2) } else { (&c2, &c1) };
            let Event::Rekeyed { epoch: 1, reply: Some(acc) } = w.receive(&x.id, &x.frame, &mut rng()).unwrap() else {
                panic!()
            };
            let Event::Rekeyed { epoch: 1, reply: Some(again) } = w.receive(&y.id, &y.frame, &mut rng()).unwrap() else {
                panic!("second copy")
            };
            assert_ne!(again.id, acc.id);
            let (p, q) = if accept_first { (&acc, &again) } else { (&again, &acc) };
            assert_eq!(a.receive(&p.id, &p.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
            assert_eq!(a.receive(&q.id, &q.frame, &mut rng()).unwrap(), Event::Ignored, "duplicate accept");
            talk(&mut a, &mut w);
            talk(&mut w, &mut a);
            assert_eq!((a.epoch(), w.epoch()), (1, 1));
        }
    }
}

/// Late accept of the first copy: the peer read the first copy just before
/// the re-send and its accept arrives after it. Same key, so the offerer
/// derives the accepter's root. The re-sent copy then reaches the
/// accepter, which sends a copy of its accept that the offerer ignores; or,
/// once the accepter has a frame of the new epoch, is ignored.
#[test]
fn late_accept_of_the_first_copy() {
    for new_frame_first in [false, true] {
        let (pa, pw) = pair(82);
        let (mut a, mut w) = (pa.session, pw.session);
        let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
        let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
        let c2 = a.start_rekey(NOW + REKEY_RESEND_SECS, &mut other_rng()).unwrap();
        assert_eq!(a.receive(&acc.id, &acc.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
        if new_frame_first {
            talk(&mut a, &mut w); // the wallet opens a frame of epoch 1 and drops its kept accept
            let mut w2 = Session::from_bytes(&w.to_v6()).unwrap();
            assert_eq!(w2.receive(&c2.id, &c2.frame, &mut rng()).unwrap(), Event::Ignored);
            w = w2;
        } else {
            let Event::Rekeyed { epoch: 1, reply: Some(again) } = w.receive(&c2.id, &c2.frame, &mut rng()).unwrap() else {
                panic!()
            };
            assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).unwrap(), Event::Ignored);
            talk(&mut a, &mut w);
        }
        talk(&mut w, &mut a);
        // the accept is not taken twice
        assert!(a.receive(&acc.id, &acc.frame, &mut rng()).is_err());
        assert_eq!((a.epoch(), w.epoch()), (1, 1));
    }
}

/// Crossing re-sends: both offers outstanding, both re-sent. The tie rule
/// decides as for first copies: the wallet's offer wins.
#[test]
fn crossing_re_sent_offers_wallet_wins() {
    let (pa, pw) = pair(83);
    let (mut a, mut w) = (pa.session, pw.session);
    let _a1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let _w1 = w.start_rekey(NOW, &mut rng()).unwrap();
    let t = NOW + REKEY_RESEND_SECS;
    let a2 = a.start_rekey(t, &mut other_rng()).unwrap();
    let w2 = w.start_rekey(t, &mut other_rng()).unwrap();
    assert_eq!(w.receive(&a2.id, &a2.frame, &mut rng()).unwrap(), Event::Ignored);
    let Event::Rekeyed { epoch: 1, reply: Some(acc) } = a.receive(&w2.id, &w2.frame, &mut rng()).unwrap() else { panic!() };
    assert_eq!(w.receive(&acc.id, &acc.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
    // after the switch no offer is outstanding on either side
    assert!(a.start_rekey(t, &mut rng()).is_ok() && w.start_rekey(t, &mut rng()).is_ok());
}

/// The offer time is saved; a version 3 state, which has none, starts the
/// bound at the first call after restore.
#[test]
fn offer_time_survives_a_restore() {
    let (pa, _) = pair(84);
    let mut a = pa.session;
    a.start_rekey(NOW, &mut rng()).unwrap();
    let saved = a.to_v6();
    let mut back = Session::from_bytes(&saved).unwrap();
    assert_eq!(back.to_v6(), saved);
    assert!(!back.rekey_due(NOW + REKEY_RESEND_SECS - 1));
    assert!(back.rekey_due(NOW + REKEY_RESEND_SECS));
    // version 3: cut the code key, offer time and sent accept flag
    let n = saved.len() - 1;
    assert_eq!((saved[n - 9 - 33], saved[n - 9], saved[n]), (1, 1, 0));
    let mut v3 = saved[..n - 9 - 33].to_vec();
    v3[0] = 3;
    let mut old = Session::from_bytes(&v3).unwrap();
    let later = NOW + 10 * REKEY_RESEND_SECS;
    assert!(!old.rekey_due(later), "first call after restore starts the bound");
    assert!(old.start_rekey(later + REKEY_RESEND_SECS - 1, &mut rng()).is_err());
    assert!(old.start_rekey(later + REKEY_RESEND_SECS, &mut rng()).is_ok());
    // an offer time without an offer is refused
    let (pb, _) = pair(85);
    let mut fresh = pb.session.to_v6();
    let m = fresh.len();
    assert_eq!((fresh[m - 2], fresh[m - 1]), (0, 0));
    fresh[m - 2] = 1;
    fresh.truncate(m - 1);
    fresh.extend_from_slice(&NOW.to_be_bytes());
    fresh.push(0);
    assert_eq!(Session::from_bytes(&fresh).err(), Some(Error::Malformed("rekey time without an offer")));
}

/// §5.3: a RekeyAccept lost at the directory. The accepter has moved and
/// the offerer has not; the offerer's re-sent offer opens under the
/// accepter's previous epoch, and the accepter answers it with the same
/// ctR sealed again there. The offerer then reaches the accepter's new
/// epoch, frames sent before the recovery included. The kept accept
/// survives a restore.
#[test]
fn lost_accept_is_recovered() {
    let (pa, pw) = pair(86);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(lost), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else {
        panic!()
    };
    let from_w = w.seal(0x7F, b"").unwrap(); // epoch 1, unreadable to the app for now
    assert!(!a.poll_ids(MAX_SKIP).contains(&from_w.id));
    assert_eq!(a.receive(&from_w.id, &from_w.frame, &mut rng()).err(), Some(Error::Crypto));
    // the app's epoch-0 request still reaches the wallet; its result goes
    // out in epoch 1
    let (rid, req) = a.request_payment(&[spec(1, 10)], 0, &mut Seeded([0x5A; 32], 0)).unwrap();
    assert!(matches!(w.receive(&req.id, &req.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
    let res = w.send_result(&broadcast(rid)).unwrap();
    assert_eq!(a.receive(&res.id, &res.frame, &mut rng()).err(), Some(Error::Crypto));
    let mut w = Session::from_bytes(&w.to_v6()).unwrap();
    let c2 = a.start_rekey(NOW + REKEY_RESEND_SECS, &mut rng()).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(again) } = w.receive(&c2.id, &c2.frame, &mut rng()).unwrap() else {
        panic!()
    };
    assert_ne!(again.id, lost.id);
    assert!(a.poll_ids(4).contains(&again.id), "next id of the wallet's epoch-0 chain");
    assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    assert!(a.poll_ids(4).contains(&from_w.id));
    assert_eq!(a.receive(&from_w.id, &from_w.frame, &mut rng()).err(), Some(Error::Malformed("unknown message type")));
    assert_eq!(a.receive(&res.id, &res.frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(rid)));
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
    // the lost original, if the directory kept it after all, is ignored
    assert_eq!(a.receive(&lost.id, &lost.frame, &mut rng()).unwrap(), Event::Ignored);
    assert_eq!(a.receive(&lost.id, &lost.frame, &mut rng()).err(), Some(Error::Crypto));
    assert_eq!((a.epoch(), w.epoch()), (1, 1));
}

/// The copy is lost as well: the next re-send, REKEY_RESEND_SECS later,
/// draws another copy. Each copy is a new frame of the previous epoch.
#[test]
fn lost_accept_and_lost_copy() {
    let (pa, pw) = pair(87);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(_lost), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
    let c2 = a.start_rekey(NOW + REKEY_RESEND_SECS, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(copy1), .. } = w.receive(&c2.id, &c2.frame, &mut rng()).unwrap() else { panic!() };
    // a replay of the same offer frame does not open twice
    assert_eq!(w.receive(&c2.id, &c2.frame, &mut rng()).err(), Some(Error::Crypto));
    let c3 = a.start_rekey(NOW + 2 * REKEY_RESEND_SECS, &mut rng()).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(copy2) } = w.receive(&c3.id, &c3.frame, &mut rng()).unwrap() else {
        panic!()
    };
    assert_ne!(copy1.id, copy2.id);
    assert_eq!(a.receive(&copy2.id, &copy2.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    assert_eq!(a.receive(&copy1.id, &copy1.frame, &mut rng()).unwrap(), Event::Ignored, "duplicate accept");
    talk(&mut w, &mut a);
    talk(&mut a, &mut w);
}

/// Only the key that was accepted draws a copy: any other offer opened
/// under the previous epoch is ignored, and the offerer does not sign up
/// for a root the accepter never derived.
#[test]
fn offer_of_another_key_under_the_previous_epoch_is_ignored() {
    let (pa, pw) = pair(88);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(_lost), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
    let (_, other_pk) = crate::crypto::kem_keygen(&mut other_rng());
    let f = a.seal(crate::session::T_REKEY_OFFER, &other_pk).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored);
    // the real key, sent again, still draws the copy
    let c2 = a.start_rekey(NOW + REKEY_RESEND_SECS, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(again), .. } = w.receive(&c2.id, &c2.frame, &mut rng()).unwrap() else { panic!() };
    assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    talk(&mut a, &mut w);
}

/// Crossing offers, the app's accept of the wallet's offer lost: the
/// wallet's re-sent offer draws the app's copy. Then the accepter's own
/// offer of the new epoch, sent while the offerer could not read it, is
/// accepted once the offerer arrives.
#[test]
fn crossing_offers_with_lost_accept() {
    let (pa, pw) = pair(90);
    let (mut a, mut w) = (pa.session, pw.session);
    let oa = a.start_rekey(NOW, &mut rng()).unwrap();
    let ow = w.start_rekey(NOW, &mut rng()).unwrap();
    assert_eq!(w.receive(&oa.id, &oa.frame, &mut rng()).unwrap(), Event::Ignored); // wallet wins the tie
    let Event::Rekeyed { epoch: 1, reply: Some(_lost) } = a.receive(&ow.id, &ow.frame, &mut rng()).unwrap() else {
        panic!()
    };
    // the app's own epoch-1 offer, due while the wallet is still in epoch 0
    let oa1 = a.start_rekey(NOW + 1, &mut other_rng()).unwrap();
    let ow2 = w.start_rekey(NOW + REKEY_RESEND_SECS, &mut rng()).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(again) } = a.receive(&ow2.id, &ow2.frame, &mut rng()).unwrap() else {
        panic!()
    };
    assert_eq!(w.receive(&again.id, &again.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    // the wallet now reads epoch 1 and accepts the app's offer there
    let Event::Rekeyed { epoch: 2, reply: Some(acc2) } = w.receive(&oa1.id, &oa1.frame, &mut rng()).unwrap() else {
        panic!()
    };
    assert_eq!(a.receive(&acc2.id, &acc2.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 2, reply: None });
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
    assert_eq!((a.epoch(), w.epoch()), (2, 2));
}

/// A sent accept is kept only with a previous epoch; a state that has one
/// without the other is refused.
#[test]
fn sent_accept_needs_the_previous_epoch() {
    let (pa, pw) = pair(91);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    w.receive(&c1.id, &c1.frame, &mut rng()).unwrap();
    let held = w.to_v6();
    let back = Session::from_bytes(&held).unwrap();
    assert_eq!(back.to_v6(), held);
    let n = held.len();
    assert_eq!(held[n - 1 - 32 - 1120], 1, "sent accept flag");
    // the same accept appended to a session with no previous epoch
    let (_, pw2) = pair(92);
    let mut bare = pw2.session.to_v6();
    assert_eq!(bare.pop(), Some(0));
    bare.extend_from_slice(&held[n - 1 - 32 - 1120..]);
    assert_eq!(Session::from_bytes(&bare).err(), Some(Error::Malformed("sent accept without a previous epoch")));
}

// ------------------------------------------------------------ key deletion at the switch (§5.3)

fn holds(state: &[u8], secret: &[u8; 32]) -> bool {
    state.windows(32).any(|w| w == secret)
}

/// The previous epoch's send chain flag in a state that has a previous epoch.
fn prev_send_flag(state: &[u8]) -> u8 {
    let at = prev_flag_at(state);
    assert_eq!(state[at], 1, "previous epoch kept");
    state[at + 1 + 4]
}

/// After the switch neither side's saved state holds the old root, while
/// late frames of the old epoch still open and the accepter can still send
/// a copy of its accept. The offerer keeps no old send chain.
#[test]
fn old_root_is_gone_after_the_switch() {
    let (pa, pw) = pair(93);
    let (mut a, mut w) = (pa.session, pw.session);
    let r0 = a.root_for_test();
    assert_eq!(w.root_for_test(), r0);
    assert!(holds(&a.to_v6(), &r0) && holds(&w.to_v6(), &r0), "control: the root is saved");
    let late = w.seal(0x7F, b"").unwrap(); // epoch 0, read after the switch
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), epoch: 1 } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
    let ws = w.to_v6();
    assert!(!holds(&ws, &r0), "accepter: old root gone");
    assert_ne!(w.root_for_test(), r0);
    assert_eq!(prev_send_flag(&ws), 1, "accepter keeps the old send chain for copies");
    assert!(matches!(a.receive(&acc.id, &acc.frame, &mut rng()), Ok(Event::Rekeyed { epoch: 1, reply: None })));
    let as_ = a.to_v6();
    assert!(!holds(&as_, &r0), "offerer: old root gone");
    assert_eq!(prev_send_flag(&as_), 0, "offerer keeps no old send chain");
    assert_eq!(a.root_for_test(), w.root_for_test());
    // what is kept still works, live and restored
    let mut a = Session::from_bytes(&as_).unwrap();
    assert_eq!(a.receive(&late.id, &late.frame, &mut rng()).err(), Some(Error::Malformed("unknown message type")), "late frame opens");
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
    assert_eq!((a.epoch(), w.epoch()), (1, 1));
}

/// The accepter's copy of a lost accept still goes out from a restored state.
#[test]
fn accept_copy_from_a_state_without_the_old_root() {
    let (pa, pw) = pair(94);
    let (mut a, mut w) = (pa.session, pw.session);
    let r0 = a.root_for_test();
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(_lost), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
    let ws = w.to_v6();
    assert!(!holds(&ws, &r0));
    let mut w = Session::from_bytes(&ws).unwrap();
    let c2 = a.start_rekey(NOW + REKEY_RESEND_SECS, &mut rng()).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(again) } = w.receive(&c2.id, &c2.frame, &mut rng()).unwrap() else { panic!() };
    assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    talk(&mut a, &mut w);
    talk(&mut w, &mut a);
}

/// A version 5 state carried the previous epoch's root, and an offerer's
/// old send chain: both are dropped on load and never written back.
#[test]
fn version_5_state_drops_the_old_root_on_load() {
    let (pa, pw) = pair(95);
    let (mut a, mut w) = (pa.session, pw.session);
    let r0 = a.root_for_test();
    let late = w.seal(0x7F, b"").unwrap();
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(lost), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
    let mut a_after = Session::from_bytes(&a.to_v6()).unwrap();
    a_after.receive(&lost.id, &lost.frame, &mut rng()).unwrap();
    let v5 = |v6: &[u8]| {
        let mut b = prev_as_v5(v6, &r0);
        b[0] = 5;
        b
    };
    // offerer, after the switch: an old send chain of ones, as version 5 kept it
    let mut a5 = v5(&a_after.to_v6());
    let at = prev_flag_at(&a5) + 1 + 4 + 32;
    a5[at..at + 72].fill(1);
    assert!(holds(&a5, &r0) && holds(&a5, &[1; 32]), "control: the old root and send chain are in the input");
    let mut a6 = Session::from_bytes(&a5).unwrap();
    let back = a6.to_v6();
    assert_eq!(back[0], 6);
    assert!(!holds(&back, &r0) && !holds(&back, &[1; 32]));
    assert_eq!(prev_send_flag(&back), 0);
    assert_eq!(a6.receive(&late.id, &late.frame, &mut rng()).err(), Some(Error::Malformed("unknown message type")));
    // accepter with a sent accept: root dropped, send chain kept, copy still sent
    let w5 = v5(&w.to_v6());
    assert!(holds(&w5, &r0));
    let mut w6 = Session::from_bytes(&w5).unwrap();
    let back = w6.to_v6();
    assert!(!holds(&back, &r0));
    assert_eq!(prev_send_flag(&back), 1);
    let c2 = a.start_rekey(NOW + REKEY_RESEND_SECS, &mut rng()).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(again) } = w6.receive(&c2.id, &c2.frame, &mut rng()).unwrap() else { panic!() };
    assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    talk(&mut a, &mut w6);
}

/// Version 6: the previous send chain is saved exactly when a sent accept
/// is; a state with one and not the other is refused.
#[test]
fn previous_send_chain_needs_a_sent_accept() {
    let (pa, pw) = pair(96);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    let (as_, ws) = (a.to_v6(), w.to_v6());
    let refused = Some(Error::Malformed("previous send chain and sent accept disagree"));
    // honest: offerer with neither, accepter with both
    assert_eq!(Session::from_bytes(&as_).unwrap().to_v6(), as_);
    assert_eq!(Session::from_bytes(&ws).unwrap().to_v6(), ws);
    // original: an offerer's state given a send chain
    let f = prev_flag_at(&as_) + 1 + 4;
    let mut bad = as_[..f].to_vec();
    bad.push(1);
    bad.extend_from_slice(&[7; 72]);
    bad.extend_from_slice(&as_[f + 1..]);
    assert_eq!(Session::from_bytes(&bad).err(), refused);
    // variant: an accepter's state with its send chain cut out
    let f = prev_flag_at(&ws) + 1 + 4;
    let mut bad = ws[..f].to_vec();
    bad.push(0);
    bad.extend_from_slice(&ws[f + 1 + 72..]);
    assert_eq!(Session::from_bytes(&bad).err(), refused);
    // the same send chain in a version 5 state is dropped, not refused
    let mut old = prev_as_v5(&as_, &[3; 32]);
    old[0] = 5;
    assert!(Session::from_bytes(&old).is_ok());
}

#[test]
fn pending_requests_capped_at_what_a_save_holds() {
    use crate::session::SEEN_CAP;
    let (pa, pw) = pair(32);
    let (mut a, mut w) = (pa.session, pw.session);
    for i in 0..SEEN_CAP {
        let (_, f) = a.request_payment(&[spec(1, 10)], 0, &mut Seeded([7; 32], i as u64)).unwrap();
        assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })), "honest request {i} refused");
    }
    // the app refuses the next request before sealing anything
    let before = a.to_v6();
    assert_eq!(a.request_payment(&[spec(1, 10)], 0, &mut rng()).err(), Some(Error::State("too many pending requests")));
    assert_eq!(a.to_v6(), before, "refused request changed the session");
    assert!(w.to_bytes().is_ok());
    // a peer that ignores the cap: the wallet refuses and can still save
    a.pending.clear();
    let (_, f) = a.request_payment(&[spec(1, 10)], 0, &mut Seeded([8; 32], 0)).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("too many pending requests")));
    assert!(w.to_bytes().is_ok(), "wallet unable to save after a request past the cap");
    // an answered request frees a slot
    let rid = w.pending_requests()[0];
    w.send_result(&broadcast(rid)).unwrap();
    assert_eq!(w.pending_requests().len(), SEEN_CAP - 1);
}

#[test]
fn restored_counters_are_bounded() {
    use crate::session::{MAX_CHAIN_N, MAX_SKIP};
    let (pa, _) = pair(33);
    let bytes = pa.session.to_v6();
    // version, role, revoked; epoch u32 at 3; root; send chain ck, mb, n at
    // 103; receive chain ck, mb, n at 175.
    const EPOCH: usize = 3;
    const SEND_N: usize = 3 + 4 + 32 + 64;
    const RECV_N: usize = SEND_N + 8 + 64;
    let with = |at: usize, v: &[u8]| {
        let mut b = bytes.clone();
        b[at..at + v.len()].copy_from_slice(v);
        b
    };
    for at in [SEND_N, RECV_N] {
        // the bound restores and round-trips; the chain still works from it
        let b = with(at, &MAX_CHAIN_N.to_be_bytes());
        let mut s = Session::from_bytes(&b).unwrap();
        assert_eq!(s.to_v6()[at..at + 8], MAX_CHAIN_N.to_be_bytes());
        assert_eq!(s.poll_ids(MAX_SKIP + 1).len(), MAX_SKIP as usize + 1);
        assert!(s.request_payment(&[spec(1, 10)], 0, &mut rng()).is_ok());
        // one past it, and the top, are refused
        for n in [MAX_CHAIN_N + 1, u64::MAX] {
            assert_eq!(
                Session::from_bytes(&with(at, &n.to_be_bytes())).err(),
                Some(Error::Malformed("chain counter")),
                "counter {n} at {at} restored"
            );
        }
    }
    let b = with(EPOCH, &(u32::MAX - 1).to_be_bytes());
    let s = Session::from_bytes(&b).unwrap();
    assert_eq!(s.to_v6()[EPOCH..EPOCH + 4], (u32::MAX - 1).to_be_bytes());
    assert_eq!(
        Session::from_bytes(&with(EPOCH, &u32::MAX.to_be_bytes())).err(),
        Some(Error::Malformed("epoch"))
    );
}

/// The accepter revokes before the offerer has its accept: the Revoke still
/// reaches the offerer, which has not switched, and one that has.
#[test]
fn revoke_reaches_an_offerer_whose_accept_was_lost() {
    // the accept lost: the offerer is still in epoch 0
    let (pa, pw) = pair(87);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(_lost), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else {
        panic!()
    };
    let rv = w.revoke().unwrap();
    assert!(a.poll_ids(MAX_SKIP).contains(&rv.id), "revoke not on the offerer's poll list");
    // the accept's id is skipped over: it may only be late
    assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
    a.accept_revoke().unwrap();
    assert_eq!(a.poll_ids(4), Vec::<[u8; 16]>::new());

    // the accept arrived, but no frame of epoch 1 has reached the accepter
    let (pa, pw) = pair(88);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else {
        panic!()
    };
    assert_eq!(a.receive(&acc.id, &acc.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    let rv = w.revoke().unwrap();
    assert!(a.poll_ids(MAX_SKIP).contains(&rv.id));
    assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
    a.accept_revoke().unwrap();
    assert!(a.is_revoked());

    // no accept held: the Revoke goes in the current epoch, as before; the
    // offerer side revoking reaches the accepter too
    let (pa, pw) = pair(89);
    let (mut a, mut w) = (pa.session, pw.session);
    let rv = a.revoke().unwrap();
    assert_eq!(w.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::Revoked);
    assert_eq!(a.revoke().err(), Some(Error::Revoked));

    let (pa, pw) = pair(90);
    let (mut a, mut w) = (pa.session, pw.session);
    let c1 = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(_lost), .. } = w.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else {
        panic!()
    };
    let rv = a.revoke().unwrap(); // epoch 0, which the accepter keeps
    assert_eq!(w.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
    w.accept_revoke().unwrap();
    assert!(w.is_revoked());
}

// ------------------------------------------------- exact values and edges

#[test]
fn os_entropy_fills_with_fresh_bytes() {
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    crate::crypto::OsEntropy.fill(&mut a);
    crate::crypto::OsEntropy.fill(&mut b);
    assert_ne!(a, [0u8; 64]);
    assert_ne!(a, b);
}

#[test]
fn schedule_and_bound_constants() {
    use crate::session::{MAX_CHAIN_N, REKEY_RESEND_SECS};
    // MAX_CHAIN_N = u64::MAX - 2 * (MAX_SKIP + 1), MAX_SKIP = 64
    assert_eq!(MAX_SKIP, 64);
    assert_eq!(MAX_CHAIN_N, u64::MAX - 130);
    // §5.3: rekey after 20 messages or within a day; an outstanding offer is
    // sent again after 14 days
    assert_eq!(REKEY_MESSAGES, 20);
    assert_eq!(REKEY_SECS, 86_400);
    assert_eq!(REKEY_RESEND_SECS, 1_209_600);
}

#[test]
fn aead_open_length_edges() {
    use crate::crypto::{TAG_LEN, open, seal};
    let k = [9u8; 32];
    let empty = seal(&k, 0, b"ad", b"");
    assert_eq!(empty.len(), TAG_LEN);
    assert_eq!(open(&k, 0, b"ad", &empty).unwrap(), Vec::<u8>::new());
    assert_eq!(open(&k, 0, b"ad", &empty[..TAG_LEN - 1]).err(), Some(Error::Crypto));
    assert_eq!(open(&k, 0, b"ad", &[]).err(), Some(Error::Crypto));
}

#[test]
fn unblock_length_edges() {
    use crate::codec::unblock;
    assert_eq!(unblock(&[0, 0]).unwrap(), &[] as &[u8]);
    assert_eq!(unblock(&[0, 2, 7, 8]).unwrap(), &[7, 8]); // body fills the block
    assert_eq!(unblock(&[0, 1, 7, 0]).unwrap(), &[7]);
    assert_eq!(unblock(&[0, 3, 7, 8]).err(), Some(Error::Malformed("block length")));
    assert_eq!(unblock(&[0, 1]).err(), Some(Error::Malformed("block length")));
    assert_eq!(unblock(&[0]).err(), Some(Error::Malformed("block")));
}

#[test]
fn pairing_accessors_report_the_offer() {
    let (app, w, _, _, _) = setup();
    assert_eq!(app.expiry(), NOW + 120);
    assert_eq!(w.expiry(), NOW + 120);
    assert_eq!(w.app_name(), "Example App");
    assert_eq!(w.route(), route());
}

#[test]
fn is_revoked_only_after_revoke() {
    let (pa, pw) = pair(70);
    let (mut a, w) = (pa.session, pw.session);
    assert!(!a.is_revoked());
    assert!(!w.is_revoked());
    a.revoke().unwrap();
    assert!(a.is_revoked());
}

#[test]
fn txid_count_edges_in_query_and_answer() {
    use crate::messages::{MAX_QUERY_TXIDS, TxStatusAnswer, TxStatusQuery};
    let txids: Vec<[u8; 32]> = (1..=MAX_QUERY_TXIDS).map(|i| [i as u8; 32]).collect();
    let q = TxStatusQuery { query_id: [1; 16], txids };
    assert_eq!(TxStatusQuery::decode(&q.encode().unwrap()).unwrap().txids.len(), MAX_QUERY_TXIDS);
    let head = |n: u16| {
        let mut b = vec![1u8; 16];
        b.extend_from_slice(&n.to_be_bytes());
        b
    };
    for n in [0u16, MAX_QUERY_TXIDS as u16 + 1] {
        let mut b = head(n);
        b.extend(std::iter::repeat_n(5u8, 32 * n as usize));
        assert_eq!(TxStatusQuery::decode(&b).err(), Some(Error::Malformed("txid count")), "query {n}");
        // the count is refused before any txid is read
        assert_eq!(TxStatusQuery::decode(&head(n)).err(), Some(Error::Malformed("txid count")), "query head {n}");
        assert_eq!(TxStatusAnswer::decode(&head(n)).err(), Some(Error::Malformed("txid count")), "answer {n}");
    }
}

#[test]
fn payment_total_at_the_limit() {
    use crate::payment::check_request;
    let a = test_ua(1);
    let max = 100_000_000;
    let at = format!("zcash:{a}?amount=1");
    assert_eq!(check_request(&at, Network::Test, max, false, true, 0).unwrap()[0].amount_zat, max);
    let over = format!("zcash:{a}?amount=1.00000001");
    assert_eq!(check_request(&over, Network::Test, max, false, true, 0).err(), Some(Error::Amount("total above limit")));
    // the money supply bound, with a wallet limit above it: 21 000 000 ZEC
    use crate::messages::MAX_MONEY_ZAT;
    assert_eq!(MAX_MONEY_ZAT, 2_100_000_000_000_000);
    let all = format!("zcash:{a}?amount=21000000");
    assert_eq!(check_request(&all, Network::Test, u64::MAX, false, true, 0).unwrap()[0].amount_zat, MAX_MONEY_ZAT);
    let b = test_ua(2);
    let past = format!("zcash:?address={a}&amount=21000000&address.1={b}&amount.1=0.00000001");
    assert_eq!(check_request(&past, Network::Test, u64::MAX, true, true, 0).err(), Some(Error::Amount("total above limit")));
}

#[test]
fn states_at_each_cap_restore() {
    use crate::session::SEEN_CAP;
    // MAX_SKIP skipped keys
    let (pa, pw) = pair(71);
    let (mut a, mut w) = (pa.session, pw.session);
    let m = MAX_SKIP as usize;
    let f: Vec<_> = (0..=m).map(|_| send(&mut a, b"x")).collect();
    w.open_raw(&f[m].id, &f[m].frame).unwrap();
    let mut back = Session::from_bytes(&w.to_v6()).unwrap();
    assert!(back.open_raw(&f[0].id, &f[0].frame).is_ok(), "skipped key 0 of {m} lost in a restore");
    assert!(back.open_raw(&f[m - 1].id, &f[m - 1].frame).is_ok());

    // SEEN_CAP pending requests
    let (pa, pw) = pair(72);
    let (mut a, mut w) = (pa.session, pw.session);
    for i in 0..SEEN_CAP {
        let (_, f) = a.request_payment(&[spec(1, 10)], 0, &mut Seeded([7; 32], i as u64)).unwrap();
        w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    }
    for s in [&a, &w] {
        let back = Session::from_bytes(&s.to_v6()).unwrap();
        assert_eq!(back.pending_requests().len(), SEEN_CAP);
    }

    // MAX_QUERIES open queries, one of them naming MAX_QUERY_TXIDS txids
    use crate::messages::MAX_QUERY_TXIDS;
    use crate::session::MAX_QUERIES;
    let (pa, _) = pair(73);
    let mut a = pa.session;
    let mut ra = Seeded([74; 32], 0);
    for _ in 0..MAX_QUERIES - 1 {
        let rid = a.request_payment(&[spec(1, 10)], 0, &mut ra).unwrap().0;
        a.query_request_status(rid, &mut ra).unwrap();
    }
    let txids: Vec<[u8; 32]> = (0..MAX_QUERY_TXIDS).map(|i| [0xC0 ^ i as u8; 32]).collect();
    a.query_tx_status(&txids, &mut ra).unwrap();
    assert_eq!(a.pending_queries().len(), MAX_QUERIES);
    let bytes = a.to_v6();
    let back = Session::from_bytes(&bytes).unwrap();
    assert_eq!(back.to_v6(), bytes);

    // the stored txid count: 0 and one past the cap are refused
    let mut mark = vec![1u8];
    mark.extend_from_slice(&(MAX_QUERY_TXIDS as u16).to_be_bytes());
    mark.extend_from_slice(&txids[0]);
    let at = bytes.windows(mark.len()).position(|w| w == mark.as_slice()).expect("tx query in state") + 1;
    let list_end = at + 2 + 32 * MAX_QUERY_TXIDS;
    let mut over = bytes[..at].to_vec();
    over.extend_from_slice(&(MAX_QUERY_TXIDS as u16 + 1).to_be_bytes());
    over.extend_from_slice(&bytes[at + 2..list_end]);
    over.extend_from_slice(&[0xEE; 32]);
    over.extend_from_slice(&bytes[list_end..]);
    assert_eq!(Session::from_bytes(&over).err(), Some(Error::Malformed("txid count")));
    let mut none = bytes[..at].to_vec();
    none.extend_from_slice(&[0, 0]);
    none.extend_from_slice(&bytes[list_end..]);
    assert_eq!(Session::from_bytes(&none).err(), Some(Error::Malformed("txid count")));
}

#[test]
fn version_3_app_state_keeps_its_record_as_written() {
    let mut ids = Seeded([0x78; 32], 0);
    let (pa, pw) = pair(75);
    let (mut a, mut w) = (pa.session, pw.session);
    let (_, f) = a.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    a.clear_seen_for_test();
    let v3 = as_v3(&a.to_v6());
    let mut v2 = v3.clone();
    v2[0] = 2;
    let from3 = Session::from_bytes(&v3).unwrap().to_v6();
    let from2 = Session::from_bytes(&v2).unwrap().to_v6();
    assert_ne!(from3, from2, "a version 3 record was rebuilt from pending like version 2");
}

// ------------------------------------------------------------- swaps (SWAP §2)

use crate::messages::{CAP_SWAPS, SwapPaymentRequest, SwapPaymentResult};
use crate::session::{T_SWAP_PAYMENT_REQUEST, T_SWAP_PAYMENT_RESULT};

fn swap_req(zat: u64) -> SwapPaymentRequest {
    SwapPaymentRequest {
        request_id: [0; 16],
        zat,
        asset: "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
        recipient: "0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2".into(),
        label: "Ana".into(),
        expires: 0,
        owed: String::new(),
    }
}

fn swap_sent(id: [u8; 16]) -> SwapPaymentResult {
    SwapPaymentResult {
        request_id: id,
        status: ResultStatus::Broadcast,
        txid: [9; 32],
        provider: "near-intents".into(),
        deposit_address: "t1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe".into(),
        deposit_memo: String::new(),
        reference: String::new(),
        reason: String::new(),
        quoted: String::new(),
    }
}

/// Paired sessions whose wallet declared `swaps`.
fn swap_pair(seed: u8) -> (Session, Session) {
    let (pa, pw) = pair(seed);
    let (mut a, mut w) = (pa.session, pw.session);
    a.wallet_hello_mut_for_test().caps |= CAP_SWAPS;
    w.wallet_hello_mut_for_test().caps |= CAP_SWAPS;
    (a, w)
}

#[test]
fn swap_request_and_result_cross_once() {
    let (mut a, mut w) = swap_pair(101);
    let (id, f) = a.request_swap_payment(&swap_req(718_453), &mut rng()).unwrap();
    assert_eq!(a.pending_requests(), &[id]);
    let got = match w.receive(&f.id, &f.frame, &mut rng()).unwrap() {
        Event::SwapPaymentRequest(r) => r,
        e => panic!("{e:?}"),
    };
    assert_eq!(got, SwapPaymentRequest { request_id: id, ..swap_req(718_453) });
    // a status query names a swap request as any other (rule 7)
    let (_, q) = a.query_request_status(id, &mut rng()).unwrap();
    assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()).unwrap(), Event::RequestStatusQuery(_)));
    let r = w.send_swap_result(&swap_sent(id)).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, &mut rng()).unwrap(), Event::SwapPaymentResult(swap_sent(id)));
    assert!(a.pending_requests().is_empty());
    // a second result for it is refused on both sides
    assert_eq!(w.send_swap_result(&swap_sent(id)).err(), Some(Error::UnknownRequest));
    let again = w.seal(T_SWAP_PAYMENT_RESULT, &swap_sent(id).encode(false).unwrap()).unwrap();
    assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).err(), Some(Error::UnknownRequest));
}

/// A result refused for an unknown request or the wrong result type leaves
/// the wallet's session byte-for-byte as it was: nothing is sealed.
#[test]
fn refused_result_leaves_the_session_unchanged() {
    let (mut a, mut w) = swap_pair(103);
    let (pid, f) = a.request_payment(&[spec(1, 150_000)], 0, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let (sid, f) = a.request_swap_payment(&swap_req(718_453), &mut Seeded([43; 32], 0)).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let before = w.to_bytes().unwrap();
    let mismatch = Some(Error::Malformed("result type does not match its request"));
    assert_eq!(w.send_result(&broadcast([0x5a; 16])).err(), Some(Error::UnknownRequest));
    assert_eq!(w.send_swap_result(&swap_sent([0x5a; 16])).err(), Some(Error::UnknownRequest));
    assert_eq!(w.send_result(&broadcast(sid)).err(), mismatch, "plain result for a swap request");
    assert_eq!(w.send_swap_result(&swap_sent(pid)).err(), mismatch, "swap result for a plain request");
    assert_eq!(w.to_bytes().unwrap(), before);
    // both still answer with their own result type
    let r1 = w.send_result(&broadcast(pid)).unwrap();
    let r2 = w.send_swap_result(&swap_sent(sid)).unwrap();
    assert_eq!(a.receive(&r1.id, &r1.frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(pid)));
    assert_eq!(a.receive(&r2.id, &r2.frame, &mut rng()).unwrap(), Event::SwapPaymentResult(swap_sent(sid)));
}

/// Rule 1: only to a wallet that set `swaps`, checked by both sides.
#[test]
fn swap_request_needs_the_capability_on_both_sides() {
    let (pa, pw) = pair(102);
    let (mut a, mut w) = (pa.session, pw.session);
    assert_eq!(a.request_swap_payment(&swap_req(1000), &mut rng()).err(), Some(Error::SwapsUnsupported));
    assert!(a.pending_requests().is_empty());
    let body = SwapPaymentRequest { request_id: [7; 16], ..swap_req(1000) }.encode(ah().max_zat, false).unwrap();
    let f = a.seal(T_SWAP_PAYMENT_REQUEST, &body).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::SwapsUnsupported));
    assert!(w.pending_requests().is_empty());
    // honest: the same wallet with the bit takes it
    w.wallet_hello_mut_for_test().caps |= CAP_SWAPS;
    let f = a.seal(T_SWAP_PAYMENT_REQUEST, &body).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::SwapPaymentRequest(_)));
    // a wallet never sends one, an app never receives one
    assert_eq!(w.request_swap_payment(&swap_req(1000), &mut rng()).err(), Some(Error::WrongDirection));
    let back = w.seal(T_SWAP_PAYMENT_REQUEST, &body).unwrap();
    assert_eq!(a.receive(&back.id, &back.frame, &mut rng()).err(), Some(Error::WrongDirection));
}

/// A result answers the kind of request it names, on both sides.
#[test]
fn result_type_must_match_the_request() {
    let (mut a, mut w) = swap_pair(103);
    let mut ids = Seeded([0x31; 32], 0);
    let (sid, f) = a.request_swap_payment(&swap_req(5000), &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let (pid, f) = a.request_payment(&[spec(1, 5000)], 0, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let mismatch = Some(Error::Malformed("result type does not match its request"));
    // wallet: the typed senders refuse the other kind and keep it pending
    assert_eq!(w.send_result(&broadcast(sid)).err(), mismatch);
    assert_eq!(w.send_swap_result(&swap_sent(pid)).err(), mismatch);
    assert_eq!(w.pending_requests().len(), 2);
    // app: a forged result of the other kind is refused and changes nothing
    let f = w.seal(T_PAYMENT_RESULT, &broadcast(sid).encode().unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), mismatch);
    let f = w.seal(T_SWAP_PAYMENT_RESULT, &swap_sent(pid).encode(false).unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), mismatch);
    assert_eq!(a.pending_requests().len(), 2);
    // honest: each kind with its own result
    let f = w.send_swap_result(&swap_sent(sid)).unwrap();
    assert!(matches!(a.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::SwapPaymentResult(_)));
    let f = w.send_result(&broadcast(pid)).unwrap();
    assert!(matches!(a.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::PaymentResult(_)));
    assert!(a.pending_requests().is_empty() && w.pending_requests().is_empty());
}

/// Rule 7: one id space with §6.2, so a swap request reusing a payment
/// request's id is a duplicate.
#[test]
fn swap_and_payment_requests_share_one_id_space() {
    let (mut a, mut w) = swap_pair(104);
    let (pid, f) = a.request_payment(&[spec(1, 5000)], 0, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let body = SwapPaymentRequest { request_id: pid, ..swap_req(1000) }.encode(ah().max_zat, false).unwrap();
    let f = a.seal(T_SWAP_PAYMENT_REQUEST, &body).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("duplicate request id")));
    // and the same swap request twice
    let body = SwapPaymentRequest { request_id: [5; 16], ..swap_req(1000) }.encode(ah().max_zat, false).unwrap();
    let f1 = a.seal(T_SWAP_PAYMENT_REQUEST, &body).unwrap();
    let f2 = a.seal(T_SWAP_PAYMENT_REQUEST, &body).unwrap();
    assert!(w.receive(&f1.id, &f1.frame, &mut rng()).is_ok());
    assert_eq!(w.receive(&f2.id, &f2.frame, &mut rng()).err(), Some(Error::Malformed("duplicate request id")));
}

/// Rules 2-4 at each bound and one past it, and the characters.
#[test]
fn swap_request_fields() {
    let max = ah().max_zat;
    let ok = |r: SwapPaymentRequest| r.check(max);
    let amount = Some(Error::Amount("swap zat"));
    assert_eq!(ok(swap_req(0)).err(), amount);
    assert_eq!(ok(swap_req(max + 1)).err(), amount);
    assert!(ok(swap_req(1)).is_ok() && ok(swap_req(max)).is_ok());
    // the supply bound, under a hello that allows the whole supply
    use crate::messages::MAX_MONEY_ZAT;
    assert!(swap_req(MAX_MONEY_ZAT).check(MAX_MONEY_ZAT).is_ok());
    assert_eq!(swap_req(MAX_MONEY_ZAT + 1).check(MAX_MONEY_ZAT + 1).err(), amount);
    assert_eq!(swap_req(MAX_MONEY_ZAT + 1).check(u64::MAX).err(), amount);
    // CAIP-19 asset types: every published and §2.1 form, each part at its
    // bounds and one past, and what CAIP-19 does not allow
    let longest = format!("{}:{}/{}:{}", "a".repeat(8), "R".repeat(32), "b".repeat(8), "x".repeat(128));
    assert_eq!(longest.len(), crate::messages::MAX_SWAP_ASSET_LEN);
    for (asset, good) in [
        ("eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", true),
        ("eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", true),
        ("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", true),
        ("stellar:pubnet/asset:USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", true),
        ("near:mainnet/nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1", true),
        ("sui:mainnet/coin:0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7%3A%3Ausdc%3A%3AUSDC", true),
        ("aptos:1/aip21:0xbae207659db88bea0cbead6da0ed00aac12edcdda169e591cd41c94180b46f3b", true),
        ("eip155:1/slip44:60", true),
        (longest.as_str(), true),
        (&format!("{}:{}/{}:{}", "a".repeat(9), "R".repeat(32), "b".repeat(8), "x".repeat(128)), false),
        (&format!("{}:{}/{}:{}", "a".repeat(8), "R".repeat(33), "b".repeat(8), "x".repeat(128)), false),
        (&format!("{}:{}/{}:{}", "a".repeat(8), "R".repeat(32), "b".repeat(9), "x".repeat(128)), false),
        (&format!("{}:{}/{}:{}", "a".repeat(8), "R".repeat(32), "b".repeat(8), "x".repeat(129)), false),
        ("ab:1/erc20:0x00", false),
        ("eip155:1/ab:0x00", false),
        ("eip155:/erc20:0x00", false),
        ("eip155:1/erc20:", false),
        ("", false),
        ("USDC", false),
        ("eip155:8453", false),
        ("EIP155:1/erc20:0x00", false),
        ("eip155:1/ERC20:0x00", false),
        ("eip155:1/erc20:0x00/771769", false),
        ("eip155:1/erc20:0x00:1", false),
        ("eip155:1:2/erc20:0x00", false),
        ("eip155:1/erc20:0x 00", false),
        ("eip155:1/erc20:0x\u{0430}0", false),
        ("eip155:1/erc20:0x00\n", false),
        ("eip155:1_x/erc20:0x00", true),
        ("eip155:1/erc20:0x_00", false),
        ("sui:mainnet/coin:0x2%3a%3asui%3a%3aSUI", false),
        ("sui:mainnet/coin:0x2%3A", true),
        ("sui:mainnet/coin:0x2%3", false),
        ("sui:mainnet/coin:0x2%", false),
        ("sui:mainnet/coin:0x2%G0", false),
        // one spelling: a byte that may stand unescaped is never escaped
        ("eip155:1/erc20:%41", false),
        ("eip155:1/erc20:0x%30", false),
        ("eip155:1/erc20:a%2Db", false),
        ("eip155:1/erc20:a%2Eb", false),
        ("eip155:1/erc20:a%7Ab", false),
        ("eip155:1/erc20:a%2Cb", true),
        // the decoded bytes are UTF-8
        ("eip155:1/erc20:caf%C3%A9", true),
        ("eip155:1/erc20:caf%C3", false),
        ("eip155:1/erc20:%FF", false),
        ("eip155:1/erc20:%C0%AF", false),
    ] {
        let r = SwapPaymentRequest { asset: asset.into(), ..swap_req(1) };
        assert_eq!(ok(r).is_ok(), good, "asset {asset:?}");
    }
    // CAIP-10 account addresses on every listed chain, the bounds, and escapes
    for (recipient, good) in [
        ("0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2", true),
        ("So11111111111111111111111111111111111111112", true),
        ("GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", true),
        ("alice.near", true),
        ("x", true),
        ("x".repeat(128).as_str(), true),
        ("x".repeat(129).as_str(), false),
        ("", false),
        ("bc1q:x", false),
        ("a/b", false),
        ("a_b", false),
        ("a%2Fb", true),
        ("a%2fb", false),
        ("0x f8", false),
        // NEAR named accounts may hold `_`, written %5F
        ("alice%5Fbob.near", true),
        ("alice_bob.near", false),
        ("alice%2Dbob.near", false),
        ("alice-bob.near", true),
        ("caf%C3%A9", true),
        ("%80", false),
    ] {
        let r = SwapPaymentRequest { recipient: recipient.into(), ..swap_req(1) };
        assert_eq!(ok(r).is_ok(), good, "recipient {recipient:?}");
    }
    for (label, good) in [
        (String::new(), true),
        ("a".repeat(96), true),
        ("a".repeat(97), false),
        ("Ana\u{202E}".into(), false),
        ("Ana\u{200B}".into(), false),
        ("علی\u{200F}".into(), true),
    ] {
        let r = SwapPaymentRequest { label: label.clone(), ..swap_req(1) };
        assert_eq!(ok(r).is_ok(), good, "label {label:?}");
    }
    // decode re-checks: bytes the encoder would refuse are refused on receipt
    let mut w = crate::codec::Writer::default();
    w.bytes(&[1; 16]).u64(1).str16("USDC", 1, 179).unwrap();
    w.str16("0xabc", 1, 128).unwrap().str16("", 0, 96).unwrap();
    assert_eq!(SwapPaymentRequest::decode(&w.0, max, false).err(), Some(Error::Swap("asset")));
    let mut w = crate::codec::Writer::default();
    w.bytes(&[1; 16]).u64(1).str16("eip155:1/erc20:0x00", 1, 179).unwrap();
    w.str16("0x a", 1, 128).unwrap().str16("", 0, 96).unwrap();
    assert_eq!(SwapPaymentRequest::decode(&w.0, max, false).err(), Some(Error::Swap("recipient")));
    // trailing bytes
    let mut b = swap_req(1).encode(max, false).unwrap();
    assert!(SwapPaymentRequest::decode(&b, max, false).is_ok());
    b.push(0);
    assert_eq!(SwapPaymentRequest::decode(&b, max, false).err(), Some(Error::Malformed("trailing bytes")));
}

/// The result: §6.3 statuses and txids, and swap details exactly when a
/// deposit was built.
#[test]
fn swap_result_fields() {
    let id = [1; 16];
    let rt = |r: &SwapPaymentResult| SwapPaymentResult::decode(&r.encode(false)?, false);
    assert!(rt(&swap_sent(id)).is_ok());
    let nothing = SwapPaymentResult {
        status: ResultStatus::Declined,
        txid: [0; 32],
        provider: String::new(),
        deposit_address: String::new(),
        reason: "no".into(),
        ..swap_sent(id)
    };
    assert!(rt(&nothing).is_ok());
    assert!(rt(&SwapPaymentResult { status: ResultStatus::NotBuilt, ..nothing.clone() }).is_ok());
    // built, not sent, id unknown: zero txid with the quote's details
    let unsent = SwapPaymentResult { status: ResultStatus::BuiltUnsent, txid: [0; 32], ..swap_sent(id) };
    assert!(rt(&unsent).is_ok());
    let refusals = [
        (SwapPaymentResult { provider: String::new(), ..swap_sent(id) }, Error::Swap("provider")),
        (SwapPaymentResult { deposit_address: String::new(), ..swap_sent(id) }, Error::Swap("deposit address")),
        (SwapPaymentResult { provider: "p".repeat(65), ..swap_sent(id) }, Error::Swap("provider")),
        (SwapPaymentResult { deposit_address: "t".repeat(129), ..swap_sent(id) }, Error::Swap("deposit address")),
        (SwapPaymentResult { deposit_memo: "a b".into(), ..swap_sent(id) }, Error::Swap("deposit memo")),
        (SwapPaymentResult { reference: "r\u{0}".into(), ..swap_sent(id) }, Error::Swap("reference")),
        (SwapPaymentResult { provider: "x".into(), ..nothing.clone() },
         Error::Malformed("swap details on a result where nothing was built")),
        (SwapPaymentResult { deposit_memo: "m".into(), ..nothing.clone() },
         Error::Malformed("swap details on a result where nothing was built")),
        (SwapPaymentResult { txid: [0; 32], ..swap_sent(id) },
         Error::Malformed("broadcast result needs a txid and no reason")),
        (SwapPaymentResult { reason: "why".into(), ..swap_sent(id) },
         Error::Malformed("broadcast result needs a txid and no reason")),
        (SwapPaymentResult { txid: [2; 32], ..nothing.clone() },
         Error::Malformed("txid on a result where nothing was built")),
    ];
    for (r, e) in refusals {
        assert_eq!(r.encode(false).err(), Some(e.clone()), "{r:?}");
    }
    // decode refuses what encode refuses: an unknown status, a detail-less broadcast
    let mut b = swap_sent(id).encode(false).unwrap();
    b[16] = 4;
    assert_eq!(SwapPaymentResult::decode(&b, false).err(), Some(Error::Malformed("status")));
    let mut w = crate::codec::Writer::default();
    w.bytes(&id).u8(0).bytes(&[9; 32]);
    for s in ["", "t1x", "", "", ""] {
        w.str16(s, 0, 200).unwrap();
    }
    assert_eq!(SwapPaymentResult::decode(&w.0, false).err(), Some(Error::Swap("provider")));
}

/// Saved and restored (state version 9, and 7), a swap request keeps its kind.
#[test]
fn swap_pending_survives_save_and_restore() {
    let (mut a, mut w) = swap_pair(105);
    let mut ids = Seeded([0x32; 32], 0);
    let (sid, f) = a.request_swap_payment(&swap_req(5000), &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let (pid, _) = a.request_payment(&[spec(1, 5000)], 0, &mut ids).unwrap();
    assert_ne!(sid, pid);
    for s in [&mut a, &mut w] {
        let saved = s.to_bytes().unwrap();
        assert_eq!(saved[0], 9);
        let back = Session::from_bytes(&saved).unwrap();
        assert_eq!(back.to_bytes().unwrap(), saved);
        *s = back;
    }
    let mismatch = Some(Error::Malformed("result type does not match its request"));
    assert_eq!(w.send_result(&broadcast(sid)).err(), mismatch);
    let f = w.send_swap_result(&swap_sent(sid)).unwrap();
    assert!(matches!(a.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::SwapPaymentResult(_)));
    assert_eq!(a.pending_requests(), &[pid]);
    // a swap id not pending, or listed twice, is refused on load
    let (mut a2, _) = swap_pair(106);
    let (sid2, _) = a2.request_swap_payment(&swap_req(5000), &mut rng()).unwrap();
    // version 7: version 9 without its 17 bytes of empty access state
    let v9 = a2.to_bytes().unwrap();
    assert_eq!(&v9[v9.len() - 17..], &[0u8; 17][..]);
    let mut good = v9[..v9.len() - 17].to_vec();
    good[0] = 7;
    assert_eq!(Session::from_bytes(&good).unwrap().to_bytes().unwrap(), v9);
    let n = good.len();
    assert_eq!(&good[n - 18..], &[&[0u8, 1][..], &sid2[..]].concat()[..]);
    let refused = Some(Error::Malformed("swap pending id not pending once"));
    let mut other = good.clone();
    other[n - 1] ^= 1;
    assert_eq!(Session::from_bytes(&other).err(), refused);
    let mut twice = good[..n - 18].to_vec();
    twice.extend_from_slice(&[0, 2]);
    twice.extend_from_slice(&sid2);
    twice.extend_from_slice(&sid2);
    assert_eq!(Session::from_bytes(&twice).err(), refused);
    // revoke forgets them
    a2.revoke().unwrap();
    assert!(a2.pending_requests().is_empty());
}

/// §6.2 rule 11: W refuses a request id among the last SEEN_CAP it
/// received, and not one that has left that record.
#[test]
fn duplicate_rule_covers_the_last_seen_cap_ids() {
    use crate::session::SEEN_CAP;
    let (pa, pw) = pair(32);
    let (mut a, mut w) = (pa.session, pw.session);
    let uri = crate::payment::build_request(&[spec(1, 5)], Network::Test, 1_000_000, false, true, 0).unwrap();
    let body = |id: u32| {
        let mut b = vec![0u8; 12];
        b.extend_from_slice(&id.to_be_bytes());
        b.extend_from_slice(&(uri.len() as u16).to_be_bytes());
        b.extend_from_slice(uri.as_bytes());
        b
    };
    let send = |a: &mut Session, w: &mut Session, id: u32| {
        let f = a.seal(T_PAYMENT_REQUEST, &body(id)).unwrap();
        let got = w.receive(&f.id, &f.frame, &mut rng());
        if got.is_ok() {
            let rid = w.pending_requests()[0];
            w.send_result(&broadcast(rid)).unwrap();
        }
        got
    };
    for id in 0..SEEN_CAP as u32 {
        assert!(matches!(send(&mut a, &mut w, id), Ok(Event::PaymentRequest { .. })), "honest request {id} refused");
    }
    // id 0 is the oldest of the last SEEN_CAP: refused, and refused again
    assert_eq!(send(&mut a, &mut w, 0).err(), Some(Error::Malformed("duplicate request id")));
    // a new id pushes id 0 out of the record
    assert!(matches!(send(&mut a, &mut w, SEEN_CAP as u32), Ok(Event::PaymentRequest { .. })));
    assert!(matches!(send(&mut a, &mut w, 0), Ok(Event::PaymentRequest { .. })), "id past the record refused");
    // accepting 0 again pushed id 1 out, and accepting 1 pushed id 2 out:
    // the record is 3..=SEEN_CAP, 0, 1
    assert!(matches!(send(&mut a, &mut w, 1), Ok(Event::PaymentRequest { .. })));
    assert!(matches!(send(&mut a, &mut w, 2), Ok(Event::PaymentRequest { .. })));
    // the record is now 4..=SEEN_CAP, 0, 1, 2
    assert_eq!(send(&mut a, &mut w, 4).err(), Some(Error::Malformed("duplicate request id")));
}

/// Seals a payment request (0x10) with id `rid` from `a`.
fn payment_body(rid: [u8; 16]) -> Vec<u8> {
    let uri = crate::payment::build_request(&[spec(1, 5)], Network::Test, 1_000_000, false, true, 0).unwrap();
    let mut b = rid.to_vec();
    b.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    b.extend_from_slice(uri.as_bytes());
    b
}

/// Sends SEEN_CAP payment requests with fresh ids from `a`, each answered
/// by `w`, which pushes every earlier id out of W's record.
fn churn_seen(a: &mut Session, w: &mut Session) {
    use crate::session::SEEN_CAP;
    for n in 0..SEEN_CAP as u32 {
        let mut rid = [0u8; 16];
        rid[12..].copy_from_slice(&n.to_be_bytes());
        let f = a.seal(T_PAYMENT_REQUEST, &payment_body(rid)).unwrap();
        assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
        w.send_result(&broadcast(rid)).unwrap();
    }
}

/// §6.2 rule 11: W refuses a request whose id is still pending, also once
/// the id has left the record of the last SEEN_CAP; an id that left the
/// record and was answered is taken again. The state stays loadable.
#[test]
fn duplicate_rule_refuses_an_id_still_pending() {
    let dup = Some(Error::Malformed("duplicate request id"));
    let x = [0xEE; 16];
    let swap = |a: &mut Session| {
        let body = SwapPaymentRequest { request_id: x, ..swap_req(1000) }.encode(ah().max_zat, false).unwrap();
        a.seal(T_SWAP_PAYMENT_REQUEST, &body).unwrap()
    };
    let reload = |w: &Session| Session::from_bytes(&w.to_bytes().unwrap()).unwrap();
    // original: a swap request pending while SEEN_CAP others pass, then re-sent
    let (mut a, mut w) = swap_pair(105);
    let f = swap(&mut a);
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::SwapPaymentRequest(_))));
    churn_seen(&mut a, &mut w);
    let f = swap(&mut a);
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), dup);
    // the same id as a payment request
    let f = a.seal(T_PAYMENT_REQUEST, &payment_body(x)).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), dup);
    assert_eq!(w.pending_requests(), &[x]);
    let mut w = reload(&w);
    // legit: answered and out of the record, the id is taken again
    w.send_swap_result(&swap_sent(x)).unwrap();
    let f = swap(&mut a);
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::SwapPaymentRequest(_))));
    assert_eq!(reload(&w).pending_requests(), &[x]);

    // variant: a payment request pending while SEEN_CAP others pass
    let (mut a, mut w) = swap_pair(106);
    let f = a.seal(T_PAYMENT_REQUEST, &payment_body(x)).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
    churn_seen(&mut a, &mut w);
    let f = a.seal(T_PAYMENT_REQUEST, &payment_body(x)).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), dup);
    let f = swap(&mut a);
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), dup);
    assert_eq!(w.pending_requests(), &[x]);
    let mut w = reload(&w);
    w.send_result(&broadcast(x)).unwrap();
    let f = a.seal(T_PAYMENT_REQUEST, &payment_body(x)).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { .. })));
    assert_eq!(reload(&w).pending_requests(), &[x]);
}

/// §2: W refuses an offer expiring more than 600 s after its own clock, and
/// takes one from an app whose clock runs up to 300 s ahead.
#[test]
fn wallet_bounds_how_far_ahead_an_offer_expires() {
    let mut ra = Seeded([5; 32], 0);
    let (app, _) = AppPairing::new(&route(), ah(), NOW, 300, &mut ra).unwrap();
    let text = app.offer_text().unwrap();
    // expiry NOW+300: 600 s ahead of a wallet clock 300 s behind
    assert!(WalletPairing::from_offer_text(&text, NOW - 300, wh()).is_ok());
    assert_eq!(
        WalletPairing::from_offer_text(&text, NOW - 301, wh()).err(),
        Some(Error::Malformed("offer expiry too far ahead"))
    );
    assert!(WalletPairing::from_offer_text(&text, NOW, wh()).is_ok());
    // an offer written to expire at the end of time
    let (mut offer, _) = crate::offer::Offer::from_text(&text).unwrap();
    offer.expiry = u64::MAX;
    let far = offer.to_text().unwrap();
    assert_eq!(
        WalletPairing::from_offer_text(&far, NOW, wh()).err(),
        Some(Error::Malformed("offer expiry too far ahead"))
    );
    assert_eq!(WalletPairing::from_offer_text(&far, 0, wh()).err(), Some(Error::Malformed("offer expiry too far ahead")));
}

// ------------------------------------------------------------ shown peer strings (§6.2 rule 8)

/// Every peer string a screen shows — the offer's app name, both hellos'
/// names, and a result's reason — is held to rule 8's characters, on encode
/// and on decode; honest text with bidi marks and joiners passes.
#[test]
fn shown_peer_strings_are_held_to_rule_8() {
    use crate::messages::SwapPaymentResult;
    use crate::offer::Offer;
    const PLACE: &str = "Q~~~Q";
    // Encoded with PLACE, then its three tildes swapped for `bad`'s 3 bytes.
    fn swapped(bytes: &[u8], bad: &str) -> Vec<u8> {
        assert_eq!(bad.len(), 3);
        let at = bytes.windows(3).position(|w| w == b"~~~").expect("placeholder");
        let mut out = bytes.to_vec();
        out[at..at + 3].copy_from_slice(bad.as_bytes());
        out
    }
    let refused = Err(Error::Label("control character"));
    let offer = |name: &str| Offer {
        psk: [1; 32], commit: [2; 32], expiry: 10, relay: "https://r.example".into(),
        ohttp_relay: "https://o.example/".into(), keys_hash: [3; 32], app_name: name.into(),
    };
    let not_built = |reason: &str| PaymentResult {
        request_id: [4; 16], status: ResultStatus::NotBuilt, txid: [0; 32], reason: reason.into(),
    };
    let swap_not_built = |reason: &str| SwapPaymentResult {
        request_id: [5; 16], status: ResultStatus::NotBuilt, txid: [0; 32], provider: String::new(),
        deposit_address: String::new(), deposit_memo: String::new(), reference: String::new(),
        reason: reason.into(), quoted: String::new(),
    };
    for bad in ["\u{202E}", "\u{2028}", "\u{2066}", "\u{FEFF}", "\u{3164}", "\u{FE0F}", "\u{034F}"] {
        let s = format!("A{bad}B");
        // original: encode refuses
        assert_eq!(WalletHello { wallet_name: s.clone(), ..wh() }.encode().map(|_| ()), refused, "{bad:?}");
        assert_eq!(AppHello { app_name: s.clone(), max_zat: 1, return_link: None }.encode().map(|_| ()), refused);
        assert_eq!(offer(&s).encode().map(|_| ()), refused);
        assert_eq!(not_built(&s).encode().map(|_| ()), refused);
        assert_eq!(swap_not_built(&s).encode(false).map(|_| ()), refused);
        if bad.len() != 3 {
            continue;
        }
        // variant: the same string arriving from a peer that encodes freely
        let wb = swapped(&WalletHello { wallet_name: PLACE.into(), ..wh() }.encode().unwrap(), bad);
        assert_eq!(WalletHello::decode(&wb).map(|_| ()), refused);
        let ab = swapped(&AppHello { app_name: PLACE.into(), max_zat: 1, return_link: None }.encode().unwrap(), bad);
        assert_eq!(AppHello::decode(&ab, 0).map(|_| ()), refused);
        let ob = swapped(&offer(PLACE).encode().unwrap(), bad);
        assert_eq!(Offer::decode(&ob).map(|_| ()), refused);
        let rb = swapped(&not_built(PLACE).encode().unwrap(), bad);
        assert_eq!(PaymentResult::decode(&rb).map(|_| ()), refused);
        let sb = swapped(&swap_not_built(PLACE).encode(false).unwrap(), bad);
        assert_eq!(SwapPaymentResult::decode(&sb, false).map(|_| ()), refused);
    }
    // a C0 control in a name
    assert_eq!(WalletHello { wallet_name: "A\nB".into(), ..wh() }.encode().map(|_| ()), refused);
    // names that show nothing are refused on both sides; a reason that shows
    // nothing is delivered, since refusing it would lose the result
    let blank = Err(Error::Label("blank"));
    for bad in ["\u{2800}", "\u{3000}", "\u{200D}"] {
        assert_eq!(WalletHello { wallet_name: bad.into(), ..wh() }.encode().map(|_| ()), blank, "{bad:?}");
        assert_eq!(AppHello { app_name: bad.into(), max_zat: 1, return_link: None }.encode().map(|_| ()), blank);
        assert_eq!(offer(bad).encode().map(|_| ()), blank);
        let wb = swapped(&WalletHello { wallet_name: "~~~".into(), ..wh() }.encode().unwrap(), bad);
        assert_eq!(WalletHello::decode(&wb).map(|_| ()), blank);
        let ab = swapped(&AppHello { app_name: "~~~".into(), max_zat: 1, return_link: None }.encode().unwrap(), bad);
        assert_eq!(AppHello::decode(&ab, 0).map(|_| ()), blank);
        let ob = swapped(&offer("~~~").encode().unwrap(), bad);
        assert_eq!(Offer::decode(&ob).map(|_| ()), blank);
        assert_eq!(PaymentResult::decode(&not_built(bad).encode().unwrap()).unwrap().reason, bad);
        assert_eq!(SwapPaymentResult::decode(&swap_not_built(bad).encode(false).unwrap(), false).unwrap().reason, bad);
    }
    // honest: right-to-left, a joiner sequence, bidi marks and an empty reason pass
    for ok in ["محفظة\u{200F}", "Zoë 👩\u{200D}💻", "東京 Wallet", "Pay \u{2764}\u{FE0F}", "葛\u{E0100}飾"] {
        let w = WalletHello { wallet_name: ok.into(), ..wh() };
        assert_eq!(WalletHello::decode(&w.encode().unwrap()).unwrap().wallet_name, ok);
        assert_eq!(Offer::decode(&offer(ok).encode().unwrap()).unwrap().app_name, ok);
        assert_eq!(PaymentResult::decode(&not_built(ok).encode().unwrap()).unwrap().reason, ok);
    }
    assert!(PaymentResult::decode(&not_built("").encode().unwrap()).is_ok());
}

// ------------------------------------------------- confirmation code (§4.4)

/// Two app sides with the same offer and nonce commitment, and two wallet
/// sides that sent the same message 1.
fn twin_pairings() -> ((AppPairing, AppPairing), (WalletPairing, WalletPairing), crate::Outgoing) {
    let make = || {
        let mut ra = Seeded([21; 32], 0);
        let (app, m0) = AppPairing::new(&route(), ah(), NOW, 120, &mut ra).unwrap();
        let mut w = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW, wh()).unwrap();
        let m1 = w.on_msg0(&m0.frame, NOW, &mut Seeded([22; 32], 0)).unwrap();
        (app, w, m1)
    };
    let (a1, w1, m1) = make();
    let (a2, w2, m1b) = make();
    assert_eq!(m1.frame, m1b.frame);
    ((a1, a2), (w1, w2), m1)
}

#[test]
fn the_message_2_sender_cannot_steer_the_code() {
    let ((mut a1, mut a2), (mut w1, mut w2), m1) = twin_pairings();
    // A's encapsulation to pkE differs between the two; nothing else does
    let (p1, m2a) = a1.on_msg1(&m1.frame, NOW, &mut Seeded([31; 32], 0)).unwrap();
    let (p2, m2b) = a2.on_msg1(&m1.frame, NOW, &mut Seeded([32; 32], 0)).unwrap();
    assert_ne!(m2a.frame, m2b.frame);
    let (q1, q2) = (w1.on_msg2(&m2a.frame, NOW).unwrap(), w2.on_msg2(&m2b.frame, NOW).unwrap());
    assert_ne!(q1.session.to_bytes().unwrap(), q2.session.to_bytes().unwrap(), "the sessions differ");
    assert_eq!(q1.confirmation_code, q2.confirmation_code, "another ss2 moved W's code");
    assert_eq!((p1.confirmation_code, p2.confirmation_code), (q1.confirmation_code.clone(), q2.confirmation_code));
}

#[test]
fn a_message_2_revealing_another_nonce_is_refused() {
    let ((mut a1, mut a2), (mut w1, _), m1) = twin_pairings();
    a1.n_a[0] ^= 1; // reveals a nonce the commitment in message 0 does not match
    let (_, bad) = a1.on_msg1(&m1.frame, NOW, &mut Seeded([31; 32], 0)).unwrap();
    assert_eq!(w1.on_msg2(&bad.frame, NOW).err(), Some(Error::CommitMismatch));
    // the refusal leaves W waiting; the honest message 2 is accepted
    let (_, good) = a2.on_msg1(&m1.frame, NOW, &mut Seeded([31; 32], 0)).unwrap();
    assert!(w1.on_msg2(&good.frame, NOW).is_ok());
}

#[test]
fn the_code_follows_each_nonce() {
    let mut codes = std::collections::HashSet::new();
    for seed in 40..48u8 {
        let (pa, _) = pair(seed);
        codes.insert(pa.confirmation_code);
    }
    assert!(codes.len() >= 7, "codes {codes:?}");
}

// ------------------------------------------------- §2.2 return, §6.1 return_link

fn pair_with(app: AppHello, wallet: WalletHello, seed: u8) -> (Paired<WalletHello>, Paired<AppHello>) {
    let mut ra = Seeded([seed; 32], 0);
    let mut rw = Seeded([seed ^ 0xFF; 32], 0);
    let (mut a, m0) = AppPairing::new(&route(), app, NOW, 120, &mut ra).unwrap();
    let mut w = WalletPairing::from_offer_text(&a.offer_text().unwrap(), NOW, wallet).unwrap();
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    let (pa, m2) = a.on_msg1(&m1.frame, NOW, &mut ra).unwrap();
    let pw = w.on_msg2(&m2.frame, NOW).unwrap();
    (pa, pw)
}

const LINK: &str = "https://my-app.example/zeconnect/return";

fn ah_link() -> AppHello {
    AppHello { return_link: Some(LINK.into()), ..ah() }
}
fn wh_bit5() -> WalletHello {
    WalletHello { caps: wh().caps | crate::messages::CAP_HANDOFF_RETURN, ..wh() }
}

#[test]
fn link_prefix_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/link-prefix.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 28);
    for c in cases {
        let link = c["link"].as_str().unwrap();
        let ok = crate::messages::check_link_prefix(link).is_ok();
        assert_eq!(ok, c["valid"].as_bool().unwrap(), "{link:?}: {}", c["why"]);
        // the same verdict through AppHello encode and a bit-5 decode
        let a = AppHello { return_link: Some(link.into()), ..ah() };
        assert_eq!(a.encode().is_ok(), ok, "encode {link:?}");
        let mut b = ah().encode().unwrap();
        b.extend_from_slice(&(link.len() as u16).to_be_bytes());
        b.extend_from_slice(link.as_bytes());
        assert_eq!(AppHello::decode(&b, CAP_HANDOFF_RETURN).is_ok(), ok, "decode {link:?}");
    }
}

#[test]
fn return_link_decodes_only_for_a_bit5_wallet() {
    let with = ah_link().encode().unwrap();
    let without = ah().encode().unwrap();
    // original: a wallet without bit 5 refuses bytes after max_zat
    assert_eq!(AppHello::decode(&with, 0), Err(Error::Malformed("trailing bytes")));
    // honest: a bit-5 wallet takes the link, and takes no link (QR pairing)
    assert_eq!(AppHello::decode(&with, CAP_HANDOFF_RETURN).unwrap(), ah_link());
    assert_eq!(AppHello::decode(&without, CAP_HANDOFF_RETURN).unwrap(), ah());
    assert_eq!(AppHello::decode(&without, 0).unwrap(), ah());
    // variants: one stray byte, a link and then more, a zero-length link
    let mut stray = without.clone();
    stray.push(0);
    assert!(AppHello::decode(&stray, CAP_HANDOFF_RETURN).is_err());
    assert!(AppHello::decode(&stray, 0).is_err());
    let mut more = with.clone();
    more.push(b'x');
    assert_eq!(AppHello::decode(&more, CAP_HANDOFF_RETURN), Err(Error::Malformed("trailing bytes")));
    let mut empty = without.clone();
    empty.extend_from_slice(&[0, 0]);
    assert_eq!(AppHello::decode(&empty, CAP_HANDOFF_RETURN), Err(Error::Malformed("string length")));
    // a length prefix past the end
    let mut short = with.clone();
    short.pop();
    assert_eq!(AppHello::decode(&short, CAP_HANDOFF_RETURN), Err(Error::Malformed("truncated")));
}

#[test]
fn handoff_return_only_when_both_sides_take_part() {
    // both: equal ret_text on each side, 55 characters, distinct from the code
    let (pa, pw) = pair_with(ah_link(), wh_bit5(), 40);
    let ret = pa.handoff_return.clone().unwrap();
    assert_eq!(pw.handoff_return.as_deref(), Some(ret.as_str()));
    assert_eq!(ret.len(), crate::handshake::RETURN_TEXT_LEN);
    assert!(ret.starts_with("zeconnect1r:"));
    assert_eq!(pw.peer_hello.return_link.as_deref(), Some(LINK));
    assert_eq!(pa.session.app_hello().return_link.as_deref(), Some(LINK));
    // another pairing gets another ret
    let (pb, _) = pair_with(ah_link(), wh_bit5(), 41);
    assert_ne!(pb.handoff_return.unwrap(), ret);
    // A asked, W lacks bit 5: A sends no link (W would refuse it) and both fall back to the code
    let (pa, pw) = pair_with(ah_link(), wh(), 42);
    assert_eq!((pa.handoff_return, pw.handoff_return), (None, None));
    assert_eq!(pw.peer_hello, ah());
    assert_eq!(pa.session.app_hello().return_link, None);
    assert_eq!(pa.confirmation_code, pw.confirmation_code);
    // W has bit 5, A did not ask (QR pairing): the code, no return
    let (pa, pw) = pair_with(ah(), wh_bit5(), 43);
    assert_eq!((pa.handoff_return, pw.handoff_return), (None, None));
    assert_eq!(pa.confirmation_code, pw.confirmation_code);
}

#[test]
fn handoff_return_text_is_bound_to_sas() {
    use crate::handshake::handoff_return_text;
    let a = handoff_return_text(&[1; 32]);
    let mut s = [1; 32];
    s[31] ^= 1;
    assert_ne!(a, handoff_return_text(&s));
    assert_eq!(a.len(), 55);
    use base64::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&a["zeconnect1r:".len()..]).unwrap();
    assert_eq!(raw, sha256(&[b"zeconnect/v1/handoff-return", &[1u8; 32]]));
}

#[test]
fn handoff_return_matches_only_the_exact_text() {
    use crate::handshake::handoff_return_matches as m;
    let (pa, _) = pair_with(ah_link(), wh_bit5(), 44);
    let ret = pa.handoff_return.unwrap();
    assert!(m(&ret, &ret.clone()));
    let mut last = ret.clone();
    let c = last.pop().unwrap();
    assert!(!m(&ret, &last), "one character short");
    assert!(!m(&ret, &format!("{last}{}", if c == 'A' { 'B' } else { 'A' })), "last character changed");
    assert!(!m(&ret, &format!("{ret}A")), "one character long");
    assert!(!m(&ret, ""));
    assert!(!m(&ret, &ret.to_uppercase()));
    let (other, _) = pair_with(ah_link(), wh_bit5(), 45);
    assert!(!m(&ret, &other.handoff_return.unwrap()), "another session's return");
}

#[test]
fn session_with_return_link_restores() {
    let (pa, pw) = pair_with(ah_link(), wh_bit5(), 46);
    for s in [&pa.session, &pw.session] {
        let back = Session::from_bytes(&s.to_bytes().unwrap()).unwrap();
        assert_eq!(back.app_hello().return_link.as_deref(), Some(LINK));
        assert_eq!(back.to_bytes().unwrap(), s.to_bytes().unwrap());
    }
}

#[test]
fn handoff_return_link_is_the_link_and_fragment() {
    use crate::handshake::{handoff_return_link as link, handoff_return_link_matches as m};
    let (pa, _) = pair_with(ah_link(), wh_bit5(), 47);
    let ret = pa.handoff_return.unwrap();
    let url = link(LINK, &ret);
    assert_eq!(url, format!("{LINK}#{ret}"));
    // honest
    assert!(m(LINK, &ret, &url));
    // variants: another path, a query, a trailing slash, no '#', a changed
    // or longer return, the bare return, empty
    for bad in [
        format!("https://my-app.example/zeconnect/other#{ret}"),
        format!("{LINK}?x#{ret}"),
        format!("{LINK}/#{ret}"),
        format!("{LINK}{ret}"),
        format!("{LINK}#{ret}x"),
        format!("{LINK}#{}", &ret[..ret.len() - 1]),
        ret.clone(),
        String::new(),
    ] {
        assert!(!m(LINK, &ret, &bad), "{bad}");
    }
}

/// Message 0 of `ah`, with its link block replaced by `blk` (2832 bytes).
fn msg0_with_block(seed: u8, a: AppHello, blk: &[u8]) -> (AppPairing, crate::Outgoing, String) {
    use crate::crypto::KEM_PK_LEN;
    use crate::handshake::{handshake_id, msg0_key};
    let (app, m0) = AppPairing::new(&route(), a, NOW, 120, &mut Seeded([seed; 32], 0)).unwrap();
    let text = app.offer_text().unwrap();
    let (offer, _) = crate::offer::Offer::from_text(&text).unwrap();
    let id0 = handshake_id(&offer.psk, 0);
    let mut pt = crate::crypto::open(&msg0_key(&offer.psk), 0, &id0, &m0.frame).unwrap();
    pt.truncate(KEM_PK_LEN + 32);
    pt.extend_from_slice(blk);
    let frame = crate::crypto::seal(&msg0_key(&offer.psk), 0, &id0, &pt);
    (app, crate::Outgoing { id: id0, frame }, text)
}

#[test]
fn message0_names_the_return_link_and_the_wallet_wakes_it() {
    use crate::handshake::{MSG0_PT, handoff_wake_link};
    let mut rw = Seeded([50; 32], 0);
    // honest: A's link in message 0; a bit-5 wallet wakes exactly it, and only after message 0
    let (a, m0) = AppPairing::new(&route(), ah_link(), NOW, 120, &mut Seeded([51; 32], 0)).unwrap();
    let mut w = WalletPairing::from_offer_text(&a.offer_text().unwrap(), NOW, wh_bit5()).unwrap();
    assert_eq!(w.wake_link(), None, "before message 0");
    w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    assert_eq!(w.wake_link(), Some(format!("{LINK}#zeconnect1w")));
    assert_eq!(handoff_wake_link(LINK), format!("{LINK}#zeconnect1w"));
    // a wallet without bit 5 takes the same message 0 and wakes nothing
    let mut w0 = WalletPairing::from_offer_text(&a.offer_text().unwrap(), NOW, wh()).unwrap();
    w0.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    assert_eq!(w0.wake_link(), None);
    // no link (QR pairing): message 0 is the empty block, all zeros, and nothing is woken
    let (a2, m0) = AppPairing::new(&route(), ah(), NOW, 120, &mut Seeded([52; 32], 0)).unwrap();
    let (offer, _) = crate::offer::Offer::from_text(&a2.offer_text().unwrap()).unwrap();
    let id0 = crate::handshake::handshake_id(&offer.psk, 0);
    let pt = crate::crypto::open(&crate::handshake::msg0_key(&offer.psk), 0, &id0, &m0.frame).unwrap();
    assert_eq!(pt.len(), MSG0_PT);
    assert!(pt[crate::crypto::KEM_PK_LEN + 32..].iter().all(|&b| b == 0));
    let mut w2 = WalletPairing::from_offer_text(&a2.offer_text().unwrap(), NOW, wh_bit5()).unwrap();
    w2.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    assert_eq!(w2.wake_link(), None);
}

#[test]
fn message0_link_block_refuses_what_is_not_a_link_prefix() {
    use crate::codec::block;
    const PAD: usize = crate::handshake::MSG0_PT - crate::crypto::KEM_PK_LEN - 32;
    let cases: Vec<(Vec<u8>, Error)> = vec![
        (block(PAD, b"http://my-app.example/r").unwrap(), Error::Malformed("link_prefix")),
        (block(PAD, b"https://my-app.example").unwrap(), Error::Malformed("link_prefix")),
        (block(PAD, &[0xff; 20]).unwrap(), Error::Malformed("link_prefix")),
        (block(PAD, LINK.repeat(8).as_bytes()).unwrap(), Error::Malformed("link_prefix")),
        ({ let mut b = block(PAD, LINK.as_bytes()).unwrap(); b[PAD - 1] = 1; b }, Error::Malformed("message 0 padding")),
        ({ let mut b = vec![0u8; PAD]; b[0] = 0xff; b[1] = 0xff; b }, Error::Malformed("message 0 padding")),
    ];
    for (i, (blk, want)) in cases.into_iter().enumerate() {
        let (_, m0, text) = msg0_with_block(60 + i as u8, ah_link(), &blk);
        let mut w = WalletPairing::from_offer_text(&text, NOW, wh_bit5()).unwrap();
        assert_eq!(w.on_msg0(&m0.frame, NOW, &mut Seeded([70; 32], 0)).err(), Some(want), "case {i}");
        assert_eq!(w.wake_link(), None, "case {i}: nothing to wake");
    }
    // honest: the same path with A's own link block is taken
    let (_, m0, text) = msg0_with_block(69, ah_link(), &block(PAD, LINK.as_bytes()).unwrap());
    let mut w = WalletPairing::from_offer_text(&text, NOW, wh_bit5()).unwrap();
    assert!(w.on_msg0(&m0.frame, NOW, &mut Seeded([70; 32], 0)).is_ok());
}

#[test]
fn wallet_refuses_an_app_hello_whose_link_is_not_message0s() {
    use crate::codec::block;
    const PAD: usize = crate::handshake::MSG0_PT - crate::crypto::KEM_PK_LEN - 32;
    let other = "https://other.example/zeconnect/return";
    // (AppHello A sends, block in message 0, W's hello, refused?)
    let cases: [(AppHello, Vec<u8>, WalletHello, bool); 5] = [
        (ah_link(), block(PAD, other.as_bytes()).unwrap(), wh_bit5(), true), // another link woken
        (ah_link(), vec![0; PAD], wh_bit5(), true),                         // none in message 0
        (ah(), block(PAD, LINK.as_bytes()).unwrap(), wh_bit5(), true),      // none in the AppHello
        (ah_link(), block(PAD, LINK.as_bytes()).unwrap(), wh_bit5(), false), // honest
        (ah_link(), block(PAD, other.as_bytes()).unwrap(), wh(), false),     // no bit 5: link ignored, code
    ];
    for (i, (a, blk, hello, refused)) in cases.into_iter().enumerate() {
        let (mut app, m0, text) = msg0_with_block(80 + i as u8, a, &blk);
        let mut w = WalletPairing::from_offer_text(&text, NOW, hello).unwrap();
        let m1 = w.on_msg0(&m0.frame, NOW, &mut Seeded([90; 32], 0)).unwrap();
        let (_, m2) = app.on_msg1(&m1.frame, NOW, &mut Seeded([91; 32], 0)).unwrap();
        let got = w.on_msg2(&m2.frame, NOW);
        if refused {
            assert_eq!(got.err(), Some(Error::Malformed("return_link differs from message 0")), "case {i}");
            // the refusal leaves the pairing waiting: the right message 2 is not re-offered here,
            // but a second try of the same frame is refused the same way
            assert!(w.on_msg2(&m2.frame, NOW).is_err(), "case {i}");
        } else {
            assert!(got.is_ok(), "case {i}");
        }
    }
}

#[test]
fn a_wake_is_only_the_exact_wake_text_on_the_link() {
    use crate::handshake::{handoff_wake_link as link, handoff_wake_matches as m};
    let url = link(LINK);
    assert!(m(LINK, &url));
    let (pa, _) = pair_with(ah_link(), wh_bit5(), 95);
    let ret = pa.handoff_return.unwrap();
    for bad in [
        format!("{LINK}#{ret}"),                       // a return is not a wake
        format!("{LINK}#zeconnect1w "),
        format!("{LINK}#zeconnect1wx"),
        format!("{LINK}#zeconnect1W"),
        format!("{LINK}zeconnect1w"),
        format!("{LINK}/#zeconnect1w"),
        "https://other.example/zeconnect/return#zeconnect1w".to_string(),
        "zeconnect1w".to_string(),
        String::new(),
    ] {
        assert!(!m(LINK, &bad), "{bad:?}");
    }
    // a wake is never taken as the return
    assert!(!crate::handshake::handoff_return_link_matches(LINK, &ret, &url));
}

// ------------------------------------------------------------ access modules (ACCESS)

use crate::access::{
    AccessGrant, AccessRequest, HistoryAnswer, HistoryEntry, HistoryState, Modules, SignInAlg,
    SignInOutcome,
};
use crate::messages::{CAP_ACCESS, CAP_VIEW_ONLY};
use crate::session::{T_ACCESS_GRANT, T_ACCESS_REQUEST, T_ADDRESS_QUERY, T_HISTORY_ANSWER};

const ACCESS_CAPS: u32 = CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES | CAP_ACCESS;
const OFFERED: Modules = Modules::ADDRESS.union(Modules::SIGN_IN).union(Modules::APP_HISTORY);

fn access_pair(seed: u8) -> (Session, Session) {
    let (pa, pw) = pair_hellos(seed, WalletHello { caps: ACCESS_CAPS, ..wh() }, ah());
    (pa.session, pw.session)
}

fn deliver(from: &mut Session, to: &mut Session, f: &crate::Outgoing) -> Result<Event, Error> {
    let _ = from;
    to.receive(&f.id, &f.frame, &mut rng())
}

/// App asks for `modules`, the wallet grants `granted` of what it offers.
fn grant(a: &mut Session, w: &mut Session, modules: Modules, granted: Modules, since: u64) {
    let (rid, f) = a.request_access(modules, &mut rng()).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::AccessRequest(_)));
    let supported = if since != 0 { OFFERED.union(Modules::FULL_HISTORY) } else { OFFERED };
    let g = w.grant_access(Some(rid), supported, granted, since).unwrap();
    assert!(matches!(a.receive(&g.id, &g.frame, &mut rng()).unwrap(), Event::AccessGrant(_)));
    assert_eq!((a.granted_modules(), w.granted_modules()), (granted, granted));
}

fn history_entry(b: u8, time: u64) -> HistoryEntry {
    HistoryEntry { txid: [b; 32], state: HistoryState::Mined, height: 3_000_000, time, in_zat: 0, out_zat: 5000 }
}

#[test]
fn access_needs_the_wallet_capability_on_both_sides() {
    let (pa, pw) = pair(110);
    let (mut a, mut w) = (pa.session, pw.session);
    let refused = Some(Error::AccessUnsupported);
    // original: the app does not ask a wallet without `access`
    assert_eq!(a.request_access(Modules::ADDRESS, &mut rng()).err(), refused);
    // variant: a peer that sends one anyway, and a grant nobody may send
    let f = a.seal(T_ACCESS_REQUEST, &AccessRequest { request_id: [1; 16], modules: Modules::ADDRESS }.encode()).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), refused);
    assert_eq!(w.grant_access(None, OFFERED, Modules::NONE, 0).err(), refused);
    let g = AccessGrant { request_id: [1; 16], supported: OFFERED, granted: Modules::ADDRESS, since: 0 };
    let f = w.seal(T_ACCESS_GRANT, &g.encode().unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), refused);
    assert_eq!(a.query_address(&mut rng()).err(), refused);
    // legitimate: with the bit, the same request crosses
    let (mut a, mut w) = access_pair(111);
    grant(&mut a, &mut w, Modules::ADDRESS, Modules::ADDRESS, 0);
}

#[test]
fn an_access_request_id_is_neither_zero_nor_open() {
    let (mut a, mut w) = access_pair(119);
    let send = |a: &mut Session, w: &mut Session, id: [u8; 16]| {
        let f = a.seal(T_ACCESS_REQUEST, &AccessRequest { request_id: id, modules: Modules::ADDRESS }.encode()).unwrap();
        w.receive(&f.id, &f.frame, &mut rng())
    };
    let refused = Some(Error::Malformed("access request id"));
    // all zero, with nothing open
    assert_eq!(send(&mut a, &mut w, [0; 16]).err(), refused);
    // the id of an open request
    assert!(matches!(send(&mut a, &mut w, [1; 16]), Ok(Event::AccessRequest(_))));
    assert_eq!(send(&mut a, &mut w, [1; 16]).err(), refused);
    // all zero beside an open request; a fresh id still opens
    assert_eq!(send(&mut a, &mut w, [0; 16]).err(), refused);
    assert!(matches!(send(&mut a, &mut w, [2; 16]), Ok(Event::AccessRequest(_))));
    // once answered, the id is no longer open
    w.grant_access(Some([1; 16]), OFFERED, Modules::ADDRESS, 0).unwrap();
    assert!(matches!(send(&mut a, &mut w, [1; 16]), Ok(Event::AccessRequest(_))));
}

#[test]
fn grants_hold_only_what_was_asked_or_held() {
    let (mut a, mut w) = access_pair(112);
    let unknown = Modules::from_bits(1 << 31);
    let (rid, f) = a.request_access(Modules::ADDRESS.union(Modules::SIGN_IN).union(unknown), &mut rng()).unwrap();
    // an unknown module bit is carried, never refused (ACCESS §2.2)
    let Event::AccessRequest(req) = w.receive(&f.id, &f.frame, &mut rng()).unwrap() else { panic!() };
    assert!(req.modules.contains(unknown));
    let over = Some(Error::Access("granted a module that was neither held nor asked for"));
    // original: granting a module not asked for
    assert_eq!(w.grant_access(Some(rid), OFFERED, Modules::APP_HISTORY, 0).err(), over);
    // variants: an unknown bit offered, a request never sent, the withdrawal id
    assert!(w.grant_access(Some(rid), OFFERED.union(unknown), Modules::ADDRESS, 0).is_err());
    assert_eq!(w.grant_access(Some([9; 16]), OFFERED, Modules::ADDRESS, 0).err(), Some(Error::UnknownRequest));
    assert_eq!(w.grant_access(Some([0; 16]), OFFERED, Modules::NONE, 0).err(), Some(Error::Access("request id")));
    // legitimate: part of what was asked
    let g = w.grant_access(Some(rid), OFFERED, Modules::ADDRESS, 0).unwrap();
    assert!(matches!(a.receive(&g.id, &g.frame, &mut rng()).unwrap(), Event::AccessGrant(_)));
    assert_eq!(a.supported_modules(), OFFERED);
    // the request is answered: a second grant for it is refused on both sides
    assert_eq!(w.grant_access(Some(rid), OFFERED, Modules::ADDRESS, 0).err(), Some(Error::UnknownRequest));
    let again = w.seal(T_ACCESS_GRANT, &AccessGrant { request_id: rid, supported: OFFERED, granted: Modules::ADDRESS, since: 0 }.encode().unwrap()).unwrap();
    assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).err(), Some(Error::UnknownRequest));
    // a hostile wallet's grant beyond the request is refused by the app
    let (rid2, f) = a.request_access(Modules::ADDRESS, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let wide = AccessGrant { request_id: rid2, supported: OFFERED, granted: Modules::ADDRESS.union(Modules::SIGN_IN), since: 0 };
    let f = w.seal(T_ACCESS_GRANT, &wide.encode().unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), over);
    assert_eq!(a.granted_modules(), Modules::ADDRESS);
    // withdrawal: within what is held, never adding
    let wd = w.grant_access(None, OFFERED, Modules::NONE, 0).unwrap();
    assert!(matches!(a.receive(&wd.id, &wd.frame, &mut rng()).unwrap(), Event::AccessGrant(g) if g.is_withdrawal()));
    assert_eq!(a.granted_modules(), Modules::NONE);
    assert_eq!(w.grant_access(None, OFFERED, Modules::ADDRESS, 0).err(), over);
}

#[test]
fn a_module_query_needs_its_grant() {
    let (mut a, mut w) = access_pair(113);
    let refused = Some(Error::Access("module not granted"));
    // original: the app does not ask before a grant
    assert_eq!(a.query_address(&mut rng()).err(), refused);
    assert_eq!(a.query_history(0, &mut rng()).err(), refused);
    // variant: a hostile app asks anyway
    let f = a.seal(T_ADDRESS_QUERY, &[3; 16]).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), refused);
    // variant: a query in flight when the wallet withdraws the grant
    grant(&mut a, &mut w, Modules::ADDRESS, Modules::ADDRESS, 0);
    let (_, q) = a.query_address(&mut rng()).unwrap();
    let wd = w.grant_access(None, OFFERED, Modules::NONE, 0).unwrap();
    assert_eq!(w.receive(&q.id, &q.frame, &mut rng()).err(), refused);
    // the app drops its open query when the withdrawal arrives
    assert_eq!(a.pending_queries().len(), 1);
    a.receive(&wd.id, &wd.frame, &mut rng()).unwrap();
    assert!(a.pending_queries().is_empty());
    // legitimate: granted again, the address crosses; a transparent one is not sent
    grant(&mut a, &mut w, Modules::ADDRESS, Modules::ADDRESS, 0);
    let (qid, q) = a.query_address(&mut rng()).unwrap();
    assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()).unwrap(), Event::AddressQuery(_)));
    assert!(w.answer_address(qid, "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU").is_err());
    let f = w.answer_address(qid, &test_ua(4)).unwrap();
    let Event::Address(got) = deliver(&mut w, &mut a, &f).unwrap() else { panic!() };
    assert_eq!(got.address, test_ua(4));
    assert!(w.answer_address(qid, &test_ua(4)).is_err(), "answered once");
}

#[test]
fn sign_in_crosses_in_parts_for_every_algorithm() {
    for (seed, alg, parts) in [(114u8, SignInAlg::MlDsa44, 1), (115, SignInAlg::MlDsa65, 2), (116, SignInAlg::MlDsa87, 2)] {
        let (mut a, mut w) = access_pair(seed);
        grant(&mut a, &mut w, Modules::SIGN_IN, Modules::SIGN_IN, 0);
        let (qid, q) = a.request_sign_in("https://shop.example", [6; 32], NOW, NOW + 600, &[alg.id()], &mut rng()).unwrap();
        assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()).unwrap(), Event::SignInRequest(_)));
        let mut frames = w.answer_sign_in(qid, true, &[7; 32], 0, NOW + 10, [1; 32]).unwrap();
        assert_eq!(frames.len(), parts, "{alg:?}");
        frames.reverse(); // parts may arrive in any order
        let last = frames.pop().unwrap();
        for f in &frames {
            assert_eq!(deliver(&mut w, &mut a, f).unwrap(), Event::SignInPending { query_id: qid });
        }
        // saved and restored between parts, the app keeps those received
        let mut a = Session::from_bytes(&a.to_bytes().unwrap()).unwrap();
        let Event::SignIn { query_id, outcome: SignInOutcome::Signed { alg: got, public_key, signature } } =
            deliver(&mut w, &mut a, &last).unwrap()
        else {
            panic!()
        };
        assert_eq!((query_id, got), (qid, alg));
        assert_eq!((public_key.len(), signature.len()), (alg.public_key_len(), alg.signature_len()));
        assert!(a.pending_queries().is_empty());
    }
    // declined: one part, nothing signed
    let (mut a, mut w) = access_pair(117);
    grant(&mut a, &mut w, Modules::SIGN_IN, Modules::SIGN_IN, 0);
    let (qid, q) = a.request_sign_in("https://shop.example", [6; 32], NOW, NOW + 600, &[2, 1], &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    let frames = w.answer_sign_in(qid, false, &[], 0, NOW, [0; 32]).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(deliver(&mut w, &mut a, &frames[0]).unwrap(), Event::SignIn { query_id: qid, outcome: SignInOutcome::Declined });
    // after expiry the wallet does not sign
    let (qid, q) = a.request_sign_in("https://shop.example", [6; 32], NOW, NOW + 600, &[2], &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    assert!(w.answer_sign_in(qid, true, &[7; 32], 0, NOW + 601, [1; 32]).is_err());
}

/// ACCESS §5.1: a wallet cannot make the app's saved state grow with parts of
/// an answer the request does not ask for, and the real answer still arrives.
#[test]
fn parts_no_answer_holds_do_not_grow_the_saved_state() {
    use crate::access::{SIGN_IN_PART_MAX, SignInPart};
    let (mut a, mut w) = access_pair(118);
    grant(&mut a, &mut w, Modules::SIGN_IN, Modules::SIGN_IN, 0);
    let (qid, q) = a.request_sign_in("https://shop.example", [6; 32], NOW, NOW + 600, &[1], &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    let before = a.to_bytes().unwrap().len();
    for (alg, why) in [(0x7777, "algorithm not accepted"), (3, "algorithm not accepted"), (1, "sign-in length")] {
        for part in 0..255 {
            let p = SignInPart { query_id: qid, status: 0, alg, part, parts: 255, bytes: vec![7; SIGN_IN_PART_MAX] };
            let f = w.seal(crate::session::T_SIGN_IN_PART, &p.encode().unwrap()).unwrap();
            assert_eq!(deliver(&mut w, &mut a, &f).err(), Some(Error::Access(why)));
        }
    }
    assert_eq!(a.to_bytes().unwrap().len(), before);
    for f in w.answer_sign_in(qid, true, &[7; 32], 0, NOW, [1; 32]).unwrap() {
        assert!(matches!(deliver(&mut w, &mut a, &f).unwrap(), Event::SignIn { outcome: SignInOutcome::Signed { .. }, .. }));
    }
}

/// ACCESS §5.3: the wallet's clock bounds the statement; it can still decline.
#[test]
fn a_sign_in_ending_too_far_ahead_can_only_be_declined() {
    let (mut a, mut w) = access_pair(119);
    grant(&mut a, &mut w, Modules::SIGN_IN, Modules::SIGN_IN, 0);
    let day = crate::access::SIGN_IN_MAX_VALIDITY;
    for (ahead, signs) in [(300, true), (301, false), (3650 * day, false)] {
        let at = NOW + ahead;
        let (qid, q) = a.request_sign_in("https://shop.example", [6; 32], at, at + day, &[1], &mut rng()).unwrap();
        w.receive(&q.id, &q.frame, &mut rng()).unwrap();
        let r = w.answer_sign_in(qid, true, &[7; 32], 0, NOW, [1; 32]);
        assert_eq!(r.err(), (!signs).then_some(Error::Access("expires too far ahead")), "{ahead}");
        if !signs {
            assert_eq!(w.answer_sign_in(qid, false, &[], 0, NOW, [0; 32]).unwrap().len(), 1);
        }
        assert!(w.pending_queries().is_empty());
    }
}

/// A session saved with names or an open sign-in that rule 8 bars loads and
/// saves to the same bytes; such a sign-in is declined, never signed.
#[test]
fn saved_text_is_not_held_to_rule_8() {
    let (mut a, mut w) = access_pair(120);
    grant(&mut a, &mut w, Modules::SIGN_IN, Modules::SIGN_IN, 0);
    let (qid, q) = a.request_sign_in("https://QQQ.example", [6; 32], NOW, NOW + 600, &[1], &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    for (s, wallet) in [(&a, false), (&w, true)] {
        let mut b = s.to_bytes().unwrap().to_vec();
        for (find, put) in [("Example Wallet", "Exampl\u{200B}allet"), ("Example App", "Ex\u{3164}le App"), ("QQQ", "\u{202E}")] {
            assert_eq!(find.len(), put.len());
            let at = b.windows(find.len()).position(|x| x == find.as_bytes()).unwrap();
            b[at..at + put.len()].copy_from_slice(put.as_bytes());
        }
        let mut back = Session::from_bytes(&b).unwrap();
        assert_eq!(back.to_bytes().unwrap()[..], b[..]);
        assert_eq!(back.app_hello().app_name, "Ex\u{3164}le App");
        if wallet {
            assert_eq!(back.answer_sign_in(qid, true, &[7; 32], 0, NOW, [1; 32]).err(), Some(Error::Access("origin")));
            assert_eq!(back.answer_sign_in(qid, false, &[], 0, NOW, [0; 32]).unwrap().len(), 1);
        }
    }
}

#[test]
fn an_open_module_query_survives_restore() {
    // The app is saved and restored while each module query is open; the
    // restored app holds the query and takes its answer.
    let mods = Modules::ADDRESS.union(Modules::APP_HISTORY);
    let (mut a, mut w) = access_pair(121);
    grant(&mut a, &mut w, mods, mods, 0);
    let mut ids = Seeded([0x49; 32], 0);
    let (addr, qa) = a.query_address(&mut ids).unwrap();
    let (hist, qh) = a.query_history(0, &mut ids).unwrap();
    let held = a.pending_queries().to_vec();
    assert_eq!(held.len(), 2);
    let saved = a.to_bytes().unwrap();
    let mut a = Session::from_bytes(&saved).unwrap();
    assert_eq!(a.pending_queries(), &held[..]);
    assert_eq!(a.to_bytes().unwrap(), saved);
    for q in [&qa, &qh] {
        w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    }
    let f = w.answer_address(addr, &test_ua(4)).unwrap();
    assert!(matches!(deliver(&mut w, &mut a, &f).unwrap(), Event::Address(got) if got.address == test_ua(4)));
    let page = HistoryAnswer { query_id: hist, read: true, since: 0, next: 0, entries: vec![history_entry(1, NOW)] };
    let f = w.answer_history(&page).unwrap();
    assert_eq!(deliver(&mut w, &mut a, &f).unwrap(), Event::History(page));
    assert!(a.pending_queries().is_empty());
}

#[test]
fn a_state_before_version_8_holds_no_module_query() {
    // Version 7 is version 9 without its access state: its open queries are
    // request and tx-status queries only, and a module query kind is refused.
    let (mut a, _) = swap_pair(122);
    let (qid, _) = a.query_tx_status(&[[0x5A; 32]], &mut rng()).unwrap();
    let v9 = a.to_bytes().unwrap();
    assert_eq!(&v9[v9.len() - 17..], &[0u8; 17][..]);
    let mut v7 = v9[..v9.len() - 17].to_vec();
    v7[0] = 7;
    // legitimate: the tx-status query restores from version 7
    assert_eq!(Session::from_bytes(&v7).unwrap().to_bytes().unwrap(), v9);
    let at = v7.windows(17).position(|w| w[..16] == qid && w[16] == 1).unwrap() + 16;
    assert_eq!(v7.windows(17).filter(|w| w[..16] == qid).count(), 1);
    for kind in [2u8, 3, 4, 5] {
        let mut bad = v7.clone();
        bad[at] = kind;
        assert_eq!(Session::from_bytes(&bad).err(), Some(Error::Malformed("query kind")), "kind {kind}");
    }
}

#[test]
fn history_pages_and_full_history_since() {
    let (mut a, mut w) = access_pair(118);
    grant(&mut a, &mut w, Modules::APP_HISTORY, Modules::APP_HISTORY, 0);
    let (qid, q) = a.query_history(0, &mut rng()).unwrap();
    assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()).unwrap(), Event::HistoryQuery { full: false, .. }));
    let page = HistoryAnswer { query_id: qid, read: true, since: 0, next: 0, entries: vec![history_entry(1, NOW), history_entry(2, NOW - 5)] };
    let f = w.answer_history(&page).unwrap();
    assert_eq!(deliver(&mut w, &mut a, &f).unwrap(), Event::History(page.clone()));
    // fullHistory: the answer starts at the grant's since, on both sides
    let (mut a, mut w) = access_pair(119);
    grant(&mut a, &mut w, Modules::FULL_HISTORY, Modules::FULL_HISTORY, NOW - 1000);
    let (qid, q) = a.query_history(0, &mut rng()).unwrap();
    assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()).unwrap(), Event::HistoryQuery { full: true, .. }));
    let other = HistoryAnswer { query_id: qid, since: NOW - 999, ..page.clone() };
    let refused = Some(Error::Access("fullHistory answers from the grant's since"));
    assert_eq!(w.answer_history(&other).err(), refused);
    let f = w.seal(T_HISTORY_ANSWER, &other.encode().unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), refused);
    let good = HistoryAnswer { query_id: qid, since: NOW - 1000, ..page };
    let f = w.answer_history(&good).unwrap();
    assert_eq!(deliver(&mut w, &mut a, &f).unwrap(), Event::History(good));
    // a held fullHistory keeps its since: a regrant may not move it
    let (rid, f) = a.request_access(Modules::FULL_HISTORY, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let all = OFFERED.union(Modules::FULL_HISTORY);
    assert_eq!(
        w.grant_access(Some(rid), all, Modules::FULL_HISTORY, NOW).err(),
        Some(Error::Access("fullHistory's since changed while held"))
    );
    assert!(w.grant_access(Some(rid), all, Modules::FULL_HISTORY, NOW - 1000).is_ok());
}

/// `v9` as version 8: the version byte 8 and, after the access state that
/// ends it, a funds-check ledger of `ledger` (count, then zat u64 + time u64 each).
fn as_v8(v9: &[u8], count: u8, entries: &[(u64, u64)]) -> Vec<u8> {
    let mut b = v9.to_vec();
    assert_eq!(b[0], 9);
    b[0] = 8;
    b.push(count);
    for (z, at) in entries {
        b.extend_from_slice(&z.to_be_bytes());
        b.extend_from_slice(&at.to_be_bytes());
    }
    b
}

#[test]
fn a_version_8_state_loads_without_its_funds_check() {
    // Version 8 kept a funds-check ledger and could hold an open funds
    // check (query kind 5); both are read and dropped, and the session
    // saves again as version 9.
    let (mut a, mut w) = access_pair(120);
    grant(&mut a, &mut w, Modules::APP_HISTORY, Modules::APP_HISTORY, 0);
    let (qid, _) = a.query_history(7, &mut rng()).unwrap();
    let v9 = a.to_bytes().unwrap();
    // original: a full ledger of four
    let full = as_v8(&v9, 4, &[(1, NOW), (2, NOW), (3, NOW), (4, NOW)]);
    assert_eq!(Session::from_bytes(&full).unwrap().to_bytes().unwrap(), v9);
    // legitimate: an empty ledger, and the wallet side
    assert_eq!(Session::from_bytes(&as_v8(&v9, 0, &[])).unwrap().to_bytes().unwrap(), v9);
    let wv9 = w.to_bytes().unwrap();
    assert_eq!(Session::from_bytes(&as_v8(&wv9, 1, &[(5, NOW)])).unwrap().to_bytes().unwrap(), wv9);
    // variants: more than four entries, a ledger cut short, a ledger after version 9's end
    let five = as_v8(&v9, 5, &[(1, NOW), (2, NOW), (3, NOW), (4, NOW), (5, NOW)]);
    assert_eq!(Session::from_bytes(&five).err(), Some(Error::Malformed("funds-check ledger")));
    let mut short = as_v8(&v9, 2, &[(1, NOW), (2, NOW)]);
    short.truncate(short.len() - 1);
    assert!(Session::from_bytes(&short).is_err());
    let mut extra = v9.to_vec();
    extra.push(0);
    assert!(Session::from_bytes(&extra).is_err());
    // an open funds check (kind 5, + zat u64) is dropped from version 8 ...
    let at = v9.windows(17).position(|x| x[..16] == qid && x[16] == 4).unwrap() + 16;
    assert_eq!(v9.windows(17).filter(|x| x[..16] == qid).count(), 1);
    let mut check = as_v8(&v9, 0, &[]);
    check[at] = 5;
    let back = Session::from_bytes(&check).unwrap();
    assert!(back.pending_queries().is_empty());
    // ... and refused in version 9
    let mut bad = v9.to_vec();
    bad[at] = 5;
    assert_eq!(Session::from_bytes(&bad).err(), Some(Error::Malformed("query kind")));
}

#[test]
fn the_fuzz_seeds_hold_the_current_state_version() {
    // session_from_bytes starts from these: a seed written by an older
    // version leaves the current layout to chance. Compiled in: these tests
    // also run in a browser, which has no files.
    macro_rules! seeds {
        ($($name:literal),*) => { [$(($name, &include_bytes!(concat!("../fuzz/seeds/session_from_bytes/", $name))[..])),*] };
    }
    let (a, _) = access_pair(126);
    let current = a.to_bytes().unwrap()[0];
    for (name, seed) in seeds!["fresh", "accepter-prev", "offerer-outstanding", "access-app", "access-wallet"] {
        assert_eq!(seed[0], current, "{name}: regenerate the seeds (docs/DEVELOPING.md, Fuzz targets)");
        assert_eq!(&Session::from_bytes(seed).unwrap().to_bytes().unwrap()[..], seed, "{name}");
    }
    // the version written only for a wallet with ids it never received
    let [(name, seed)] = seeds!["never-received"];
    assert_eq!(seed[0], 10, "{name}");
    assert_eq!(&Session::from_bytes(seed).unwrap().to_bytes().unwrap()[..], seed, "{name}");
    // an older version's seeds load and save as the current one
    for (name, seed) in seeds!["v7-fresh", "v7-accepter-prev", "v7-offerer-outstanding"] {
        assert_eq!((seed[0], Session::from_bytes(seed).unwrap().to_bytes().unwrap()[0]), (7, current), "{name}");
    }
}

#[test]
fn view_only_pairs_only_with_a_wallet_that_takes_it() {
    let view = AppHello { max_zat: 0, ..ah() };
    let vw = WalletHello { caps: ACCESS_CAPS | CAP_VIEW_ONLY, ..wh() };
    // legitimate: a viewOnly wallet pairs a view-only app
    let (pa, pw) = pair_hellos(121, vw.clone(), view.clone());
    let (mut a, mut w) = (pa.session, pw.session);
    assert!(a.is_view_only() && w.is_view_only());
    let refused = Some(Error::Access("view-only session"));
    // original: the app sends no payment request
    assert_eq!(a.request_payment(&[spec(1, 10)], 0, &mut rng()).err(), refused);
    a.wallet_hello_mut_for_test().caps |= CAP_SWAPS;
    assert_eq!(a.request_swap_payment(&swap_req(10), &mut rng()).err(), refused);
    // variant: a peer that sends one anyway
    let mut body = [5u8; 16].to_vec();
    let uri = format!("zcash:{}?amount=0.0000001", test_ua(1));
    body.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    body.extend_from_slice(uri.as_bytes());
    let f = a.seal(T_PAYMENT_REQUEST, &body).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), refused);
    // the modules still work
    grant(&mut a, &mut w, Modules::ADDRESS, Modules::ADDRESS, 0);
    assert!(a.query_address(&mut rng()).is_ok());
    // variant: a wallet without viewOnly is not paired, by either side
    let mut ra = Seeded([122; 32], 0);
    let (mut app, m0) = AppPairing::new(&route(), view.clone(), NOW, 120, &mut ra).unwrap();
    let mut wp = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW + 1, wh()).unwrap();
    let m1 = wp.on_msg0(&m0.frame, NOW, &mut Seeded([1; 32], 0)).unwrap();
    assert_eq!(app.on_msg1(&m1.frame, NOW + 2, &mut ra).err(), Some(Error::AccessUnsupported));
    // legitimate: a paying app still pairs a viewOnly wallet, and pays
    let (pa, pw) = pair_hellos(123, vw, ah());
    let (mut a, mut w) = (pa.session, pw.session);
    assert!(!a.is_view_only());
    let (_, f) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::PaymentRequest { .. }));
}

#[test]
fn access_state_survives_restore_and_refuses_inconsistency() {
    let (mut a, mut w) = access_pair(124);
    grant(&mut a, &mut w, Modules::APP_HISTORY, Modules::APP_HISTORY, 0);
    let (_, f) = a.request_access(Modules::ADDRESS, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let (_, q) = a.query_history(7, &mut rng()).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    for s in [&a, &w] {
        let b = s.to_bytes().unwrap();
        assert_eq!(b[0], 9);
        let back = Session::from_bytes(&b).unwrap();
        assert_eq!(back.to_bytes().unwrap(), b);
        assert_eq!(back.granted_modules(), Modules::APP_HISTORY);
        assert_eq!(back.pending_queries().len(), 1);
    }
    // an open history query with its grant gone is refused on load
    let b = w.to_bytes().unwrap();
    let n = b.len();
    // tail: supported 4, granted 4, since 8, open count 1 + one 20
    let granted_at = n - 21 - 8 - 4;
    assert_eq!(&b[granted_at..granted_at + 4], &Modules::APP_HISTORY.bits().to_be_bytes());
    let mut bad = b.to_vec();
    bad[granted_at..granted_at + 4].copy_from_slice(&Modules::ADDRESS.bits().to_be_bytes());
    assert_eq!(Session::from_bytes(&bad).err(), Some(Error::Malformed("open query of a module not granted")));
    // a payment request pending in a view-only session is refused on load
    let (pa, pw) = pair_hellos(125, WalletHello { caps: ACCESS_CAPS | CAP_VIEW_ONLY, ..wh() }, ah());
    let (mut a, _) = (pa.session, pw.session);
    a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    let b = a.to_bytes().unwrap().to_vec();
    let max = ah().max_zat.to_be_bytes();
    let at = b.windows(8).position(|x| x == max).unwrap();
    assert_eq!(b.windows(8).filter(|x| *x == max).count(), 1);
    let mut bad = b.clone();
    bad[at..at + 8].copy_from_slice(&[0; 8]);
    assert_eq!(Session::from_bytes(&bad).err(), Some(Error::Malformed("payment request in a view-only session")));
}

#[test]
fn saved_access_state_refusals() {
    use crate::access::SignInAssembly;
    use crate::codec::{Reader, Writer};
    // sign-in parts in flight: some received, never none or all
    let asm = |parts: u8, slots: &[Option<usize>]| {
        let mut w = Writer::default();
        w.u8(1).u8(0).u16(1).u8(parts);
        for s in slots {
            match s {
                Some(n) => {
                    w.u8(1).u16(*n as u16).bytes(&vec![9; *n]);
                }
                None => {
                    w.u8(0);
                }
            }
        }
        SignInAssembly::read(&mut Reader::new(&w.0)).map(|_| ())
    };
    let parts = Err(Error::Malformed("sign-in parts"));
    assert_eq!(asm(2, &[Some(4000), None]), Ok(()));
    assert_eq!(asm(0, &[]), parts);
    assert_eq!(asm(2, &[None, None]), parts);
    assert_eq!(asm(2, &[Some(10), Some(10)]), parts);
    assert_eq!(asm(2, &[Some(4001), None]), Err(Error::Malformed("sign-in part")));
    assert_eq!(SignInAssembly::read(&mut Reader::new(&[2])).map(|_| ()), Err(Error::Malformed("flag")));
    // the session's access tail: supported 4, granted 4, since 8, open
    let (mut a, mut w) = access_pair(126);
    grant(&mut a, &mut w, Modules::ADDRESS, Modules::ADDRESS, 0);
    let b = a.to_bytes().unwrap().to_vec();
    let n = b.len();
    assert!(Session::from_bytes(&b).is_ok());
    let tail = n - 17;
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut x = b.clone();
        f(&mut x);
        Session::from_bytes(&x).err()
    };
    let state = Some(Error::Malformed("access grant state"));
    // granted beyond supported; since without fullHistory
    assert_eq!(with(&|x| x[tail + 4..tail + 8].copy_from_slice(&(1u32 << 31).to_be_bytes())), state);
    assert_eq!(with(&|x| x[tail + 15] = 1), state);
    // five open requests; one id twice
    let opens = |k: u8, same: bool| {
        move |x: &mut Vec<u8>| {
            x.truncate(n - 1);
            x.push(k);
            for i in 0..k {
                x.extend_from_slice(&[if same { 1 } else { i + 1 }; 16]);
                x.extend_from_slice(&1u32.to_be_bytes());
            }
        }
    };
    assert!(with(&opens(4, false)).is_none());
    assert_eq!(with(&opens(5, false)), Some(Error::Malformed("open access requests")));
    assert_eq!(with(&opens(2, true)), Some(Error::Malformed("open access requests")));
}

#[test]
fn full_history_since_is_the_grants_on_both_sides() {
    let (mut a, mut w) = access_pair(121);
    grant(&mut a, &mut w, Modules::ADDRESS, Modules::ADDRESS, 0);
    assert_eq!((a.full_history_since(), w.full_history_since()), (0, 0));
    let (mut a, mut w) = access_pair(122);
    grant(&mut a, &mut w, Modules::FULL_HISTORY, Modules::FULL_HISTORY, NOW - 1000);
    assert_eq!((a.full_history_since(), w.full_history_since()), (NOW - 1000, NOW - 1000));
}

#[test]
fn a_wider_grant_keeps_the_open_queries_it_still_covers() {
    let (mut a, mut w) = access_pair(123);
    grant(&mut a, &mut w, Modules::ADDRESS, Modules::ADDRESS, 0);
    let (qid, q) = a.query_address(&mut rng()).unwrap();
    assert!(matches!(w.receive(&q.id, &q.frame, &mut rng()).unwrap(), Event::AddressQuery(_)));
    // the wallet adds SIGN_IN; the address query stays open on both sides
    grant(&mut a, &mut w, Modules::SIGN_IN, Modules::ADDRESS.union(Modules::SIGN_IN), 0);
    assert_eq!(a.pending_queries().len(), 1);
    assert_eq!(w.pending_queries().len(), 1);
    let f = w.answer_address(qid, &test_ua(5)).unwrap();
    let Event::Address(got) = deliver(&mut w, &mut a, &f).unwrap() else { panic!() };
    assert_eq!(got.address, test_ua(5));
    assert!(a.pending_queries().is_empty());
}

// ------------------------------------------- expiry and withdrawal (§6.7)

use crate::messages::{CAP_LIFECYCLE, SwapDetails};
use crate::session::{PollIds, SEEN_CAP, T_PAIRING_CONFIRMED, T_REQUEST_WITHDRAW, T_REVOKE};

const LIFECYCLE_CAPS: u32 = CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES | CAP_SWAPS | CAP_LIFECYCLE;
const EXPIRES: u64 = NOW + 900;

/// Paired sessions whose wallet declared `lifecycle` and `swaps`.
fn lifecycle_pair(seed: u8) -> (Session, Session) {
    let (pa, pw) = pair_hellos(seed, WalletHello { caps: LIFECYCLE_CAPS, ..wh() }, ah());
    (pa.session, pw.session)
}

/// A PaymentRequest body: id, a one-payee URI, and `tail` after it.
fn request_body(request_id: [u8; 16], tail: &[u8]) -> Vec<u8> {
    let uri = format!("zcash:{}?amount=0.0000001", test_ua(1));
    let mut body = request_id.to_vec();
    body.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    body.extend_from_slice(uri.as_bytes());
    body.extend_from_slice(tail);
    body
}

fn not_built(request_id: [u8; 16]) -> PaymentResult {
    PaymentResult { request_id, status: ResultStatus::NotBuilt, txid: [0; 32], reason: "withdrawn".into() }
}

#[test]
fn expires_crosses_with_each_request() {
    let (mut a, mut w) = lifecycle_pair(140);
    let mut ids = Seeded([140; 32], 0);
    for expires in [1, EXPIRES, u64::MAX] {
        let (rid, f) = a.request_payment(&[spec(1, 10)], expires, &mut ids).unwrap();
        let Event::PaymentRequest { request_id, expires: got, .. } = w.receive(&f.id, &f.frame, &mut rng()).unwrap() else { panic!() };
        assert_eq!((request_id, got), (rid, expires));
        let (sid, f) = a.request_swap_payment(&SwapPaymentRequest { expires, ..swap_req(10) }, &mut ids).unwrap();
        let got = w.receive(&f.id, &f.frame, &mut rng()).unwrap();
        assert_eq!(got, Event::SwapPaymentRequest(SwapPaymentRequest { request_id: sid, expires, ..swap_req(10) }));
    }
}

/// `expires` 0 to a wallet that declared `lifecycle`: refused by the sender
/// and by the receiver, for both kinds of request.
#[test]
fn expires_zero_is_refused_with_the_capability() {
    let (mut a, mut w) = lifecycle_pair(141);
    let refused = Some(Error::Malformed("expires"));
    assert_eq!(a.request_payment(&[spec(1, 10)], 0, &mut rng()).err(), refused);
    assert_eq!(a.request_swap_payment(&swap_req(10), &mut rng()).err(), refused);
    assert!(a.pending_requests().is_empty());
    // from an app that skips its check: zero, absent, and with a byte after it
    let swap = |tail: &[u8]| {
        let mut b = SwapPaymentRequest { request_id: [6; 16], ..swap_req(10) }.encode(ah().max_zat, false).unwrap();
        b.extend_from_slice(tail);
        b
    };
    let owed_none = [0u8; 2];
    for (time, after, e) in [
        (&[0u8; 8][..], &[][..], Error::Malformed("expires")),
        (&[], &[], Error::Malformed("truncated")),
        (&[1; 7], &[], Error::Malformed("truncated")),
        (&EXPIRES.to_be_bytes(), &[0], Error::Malformed("trailing bytes")),
    ] {
        let tail = [time, after].concat();
        let swap_tail = [time, if time.len() == 8 { &owed_none } else { &[] }, after].concat();
        for (ty, body) in
            [(T_PAYMENT_REQUEST, request_body([5; 16], &tail)), (T_SWAP_PAYMENT_REQUEST, swap(&swap_tail))]
        {
            let f = a.seal(ty, &body).unwrap();
            assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(e.clone()), "{ty:#x} {tail:?}");
        }
    }
    assert!(w.pending_requests().is_empty());
    // honest: the same bodies with an end time; a refused id was not recorded
    for (ty, body) in [
        (T_PAYMENT_REQUEST, request_body([5; 16], &EXPIRES.to_be_bytes())),
        (T_SWAP_PAYMENT_REQUEST, swap(&[&EXPIRES.to_be_bytes()[..], &owed_none].concat())),
    ] {
        let f = a.seal(ty, &body).unwrap();
        assert!(w.receive(&f.id, &f.frame, &mut rng()).is_ok(), "{ty:#x}");
    }
    assert_eq!(w.pending_requests(), &[[5; 16], [6; 16]]);
}

/// An `expires` to a wallet that did not declare `lifecycle`: refused by the
/// sender and, as trailing bytes, by the receiver; without it both kinds of
/// request cross and read as `expires` 0.
#[test]
fn expires_is_refused_without_the_capability() {
    let (mut a, mut w) = swap_pair(142);
    for expires in [1, EXPIRES] {
        assert_eq!(a.request_payment(&[spec(1, 10)], expires, &mut rng()).err(), Some(Error::LifecycleUnsupported));
        let req = SwapPaymentRequest { expires, ..swap_req(10) };
        assert_eq!(a.request_swap_payment(&req, &mut rng()).err(), Some(Error::LifecycleUnsupported));
        let body = SwapPaymentRequest { request_id: [6; 16], ..req }.encode(ah().max_zat, true).unwrap();
        for (ty, body) in [(T_SWAP_PAYMENT_REQUEST, body), (T_PAYMENT_REQUEST, request_body([5; 16], &expires.to_be_bytes()))] {
            let f = a.seal(ty, &body).unwrap();
            assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("trailing bytes")), "{ty:#x}");
        }
    }
    assert!(a.pending_requests().is_empty() && w.pending_requests().is_empty());
    let mut ids = Seeded([142; 32], 0);
    let (_, f) = a.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { expires: 0, .. })));
    let (_, f) = a.request_swap_payment(&swap_req(10), &mut ids).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::SwapPaymentRequest(r)) if r.expires == 0));
}

/// A withdrawal of a pending request, of either kind: reported each time it
/// is sent, the request pending on both sides until its result.
#[test]
fn withdraw_a_pending_request() {
    let (mut a, mut w) = lifecycle_pair(143);
    let mut ids = Seeded([143; 32], 0);
    let (rid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let (sid, f) = a.request_swap_payment(&SwapPaymentRequest { expires: EXPIRES, ..swap_req(10) }, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    for (id, swap) in [(rid, false), (sid, true), (rid, false)] {
        let f = a.withdraw_request(&id).unwrap();
        assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::RequestWithdrawn { request_id: id, swap });
        assert_eq!((a.pending_requests(), w.pending_requests()), (&[rid, sid][..], &[rid, sid][..]));
    }
    let r = w.send_result(&not_built(rid)).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, &mut rng()).unwrap(), Event::PaymentResult(not_built(rid)));
    // a withdrawal that crosses the person's approval: the payment stands
    let r = w.send_swap_result(&swap_sent(sid)).unwrap();
    let f = a.withdraw_request(&sid).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored, "answered already");
    assert_eq!(a.receive(&r.id, &r.frame, &mut rng()).unwrap(), Event::SwapPaymentResult(swap_sent(sid)));
    // an answered request is not withdrawn, and one never sent neither
    for id in [rid, sid, [0x5A; 16]] {
        assert_eq!(a.withdraw_request(&id).err(), Some(Error::UnknownRequest));
    }
}

#[test]
fn withdraw_needs_the_capability_and_goes_to_the_wallet() {
    let (mut a, mut w) = swap_pair(144);
    let (rid, f) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    // the sender, then the receiver of one sent anyway: a pending request and one never seen
    assert_eq!(a.withdraw_request(&rid).err(), Some(Error::LifecycleUnsupported));
    for id in [rid, [7; 16]] {
        let f = a.seal(T_REQUEST_WITHDRAW, &id).unwrap();
        assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::LifecycleUnsupported));
    }
    let f = raw_request(&mut a, [7; 16], &format!("zcash:{}?amount=0.0000001", test_ua(1)));
    assert!(w.receive(&f.id, &f.frame, &mut rng()).is_ok(), "a refused withdrawal records nothing");
    // directions
    let (mut a, mut w) = lifecycle_pair(145);
    let (rid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    assert_eq!(w.withdraw_request(&rid).err(), Some(Error::WrongDirection));
    let f = w.seal(T_REQUEST_WITHDRAW, &rid).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::WrongDirection));
    // the body is the id alone
    for (body, e) in [(vec![7; 15], "truncated"), (vec![7; 17], "trailing bytes")] {
        let f = a.seal(T_REQUEST_WITHDRAW, &body).unwrap();
        assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed(e)));
    }
    let f = a.withdraw_request(&rid).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::RequestWithdrawn { request_id: rid, swap: false });
}

/// A withdrawal that arrives before its request: no event, the request
/// refused when it arrives, and each status query about it answered unknown,
/// also after a save and restore. A request received stays one that is never
/// answered unknown.
#[test]
fn withdraw_before_the_request_arrives() {
    let (mut a, mut w) = lifecycle_pair(146);
    let mut ids = Seeded([146; 32], 0);
    let (rid, late) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    let swap = SwapPaymentRequest { expires: EXPIRES, ..swap_req(10) };
    let (sid, late_swap) = a.request_swap_payment(&swap, &mut ids).unwrap();
    for id in [rid, sid, rid] {
        let f = a.withdraw_request(&id).unwrap();
        assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored);
    }
    assert!(w.pending_requests().is_empty());
    let saved = w.to_bytes().unwrap();
    assert_eq!(saved[0], 10);
    let mut w = Session::from_bytes(&saved).unwrap();
    assert_eq!(w.to_bytes().unwrap(), saved);
    for f in [&late, &late_swap] {
        assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("duplicate request id")));
    }
    // asked twice: the first answer may be lost (§6.4)
    for id in [rid, sid, rid] {
        let (qid, q) = a.query_request_status(id, &mut ids).unwrap();
        w.receive(&q.id, &q.frame, &mut rng()).unwrap();
        let out = w.answer_request_status(&rs(qid, id, RequestState::Unknown, 0, 0)).unwrap();
        assert!(matches!(a.receive(&out.id, &out.frame, &mut rng()), Ok(Event::RequestStatus(_))));
    }
    // received, answered, then withdrawn: still received
    let (done, f) = a.request_payment(&[spec(2, 10)], EXPIRES, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let _lost = w.send_result(&broadcast(done)).unwrap();
    let f = a.withdraw_request(&done).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored);
    let mut w = Session::from_bytes(&w.to_bytes().unwrap()).unwrap();
    let (qid, q) = a.query_request_status(done, &mut ids).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    assert_eq!(
        w.answer_request_status(&rs(qid, done, RequestState::Unknown, 0, 0)).err(),
        Some(Error::State("unknown for a request this session received"))
    );
}

/// The ids of requests never received leave with the record they are part of,
/// and a state whose list of them does not fit it is refused.
#[test]
fn never_received_ids_stay_within_the_seen_record() {
    let (mut a, mut w) = lifecycle_pair(147);
    let id = |i: usize| {
        let mut x = [0xEE; 16];
        x[..8].copy_from_slice(&(i as u64).to_be_bytes());
        x
    };
    for i in 0..=SEEN_CAP {
        let f = a.seal(T_REQUEST_WITHDRAW, &id(i)).unwrap();
        assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored);
    }
    let b = w.to_bytes().unwrap().to_vec();
    assert_eq!(Session::from_bytes(&b).unwrap().to_bytes().unwrap()[..], b);
    let tail = b.len() - 2 - 16 * SEEN_CAP;
    assert_eq!(&b[tail..tail + 18], &[&(SEEN_CAP as u16).to_be_bytes()[..], &id(1)].concat());

    let (mut a, mut w) = lifecycle_pair(148);
    let mut ids = Seeded([148; 32], 0);
    let (pid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let f = a.seal(T_REQUEST_WITHDRAW, &id(1)).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let b = w.to_bytes().unwrap().to_vec();
    let end = b.len() - 18;
    let with = |list: &[[u8; 16]]| {
        let mut x = b[..end].to_vec();
        x.extend_from_slice(&(list.len() as u16).to_be_bytes());
        x.extend(list.iter().flatten());
        Session::from_bytes(&x).map(|_| ())
    };
    let refused = Err(Error::Malformed("never received ids"));
    assert_eq!(with(&[id(1)]), Ok(()));
    assert_eq!(with(&[]), refused, "written as version 9");
    assert_eq!(with(&[id(2)]), refused, "not in the record");
    assert_eq!(with(&[pid]), refused, "pending, so received");
    assert_eq!(with(&[id(1), id(1)]), refused, "twice");
    // an app receives no request
    let (qid, _) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    let mut x = a.to_bytes().unwrap().to_vec();
    x[0] = 10;
    x.extend_from_slice(&1u16.to_be_bytes());
    x.extend_from_slice(&qid);
    assert_eq!(Session::from_bytes(&x).err(), Some(Error::Malformed("never received ids")));
}

/// Sessions saved before `lifecycle` existed: the state loads, saves to the
/// same bytes, and carries on as one without the capability.
#[test]
fn a_state_saved_before_withdraw_behaves_as_without_it() {
    let app = &include_bytes!("../fuzz/seeds/session_from_bytes/access-app")[..];
    let wallet = &include_bytes!("../fuzz/seeds/session_from_bytes/access-wallet")[..];
    let (mut a, mut w) = (Session::from_bytes(app).unwrap(), Session::from_bytes(wallet).unwrap());
    assert_eq!((&a.to_bytes().unwrap()[..], &w.to_bytes().unwrap()[..]), (app, wallet));
    assert!(!a.wallet_hello().lifecycle() && !w.wallet_hello().lifecycle());
    assert_eq!(a.request_payment(&[spec(1, 10)], EXPIRES, &mut rng()).err(), Some(Error::LifecycleUnsupported));
    let (rid, f) = a.request_payment(&[spec(1, 10)], 0, &mut rng()).unwrap();
    assert!(matches!(w.receive(&f.id, &f.frame, &mut rng()), Ok(Event::PaymentRequest { expires: 0, .. })));
    assert_eq!(a.withdraw_request(&rid).err(), Some(Error::LifecycleUnsupported));
    let f = a.seal(T_REQUEST_WITHDRAW, &rid).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::LifecycleUnsupported));
    // with the capability declared, it is saved with the session
    let (a, w) = lifecycle_pair(149);
    for s in [a, w] {
        assert!(Session::from_bytes(&s.to_bytes().unwrap()).unwrap().wallet_hello().lifecycle());
    }
}

/// A memo and a message reach the wallet through the session, and a memo
/// that breaks §6.2 rule 6 refuses the request there.
#[test]
fn memo_and_message_reach_the_wallet() {
    let (mut a, mut w) = swap_pair(150);
    let uri = |memo: &str| format!("zcash:{}?amount=0.0000001&memo={memo}&message=Dinner%20split", test_ua(1));
    let f = raw_request(&mut a, [1; 16], &uri("VGhhbmtzIQpBbmE")); // "Thanks!\nAna"
    let Event::PaymentRequest { payments, .. } = w.receive(&f.id, &f.frame, &mut rng()).unwrap() else { panic!() };
    assert_eq!((payments[0].memo.as_deref(), payments[0].message.as_deref()), (Some("Thanks!\nAna"), Some("Dinner split")));
    let f = raw_request(&mut a, [2; 16], &uri("_wE")); // 0xFF 0x01
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Memo("not text")));
    assert_eq!(w.pending_requests(), &[[1; 16]]);
}

/// The `requests` of the published vectors: what each body says, or its
/// refusal, as a wallet reads it from a session.
#[test]
fn published_request_bodies_read_as_they_say() {
    let v: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/connect-v1.json")).unwrap();
    let (mut taken, mut refused) = (0, 0);
    for r in v["requests"].as_array().unwrap() {
        let hello = WalletHello { caps: r["caps"].as_u64().unwrap() as u32, ..wh() };
        let (mut a, mut w) = {
            let (pa, pw) = pair_hellos(152, hello, AppHello { max_zat: r["max_zat"].as_u64().unwrap(), ..ah() });
            (pa.session, pw.session)
        };
        let f = a.seal(T_PAYMENT_REQUEST, &hex::decode(r["body"].as_str().unwrap()).unwrap()).unwrap();
        let got = w.receive(&f.id, &f.frame, &mut rng());
        let Some(want) = r["payments"].as_array() else {
            assert!(got.is_err(), "{r}");
            refused += 1;
            continue;
        };
        let Ok(Event::PaymentRequest { request_id, uri, payments, expires }) = got else { panic!("{r}: {got:?}") };
        assert_eq!((hex::encode(request_id), uri.as_str()), (r["request_id"].as_str().unwrap().into(), r["uri"].as_str().unwrap()));
        assert_eq!(expires, r["expires"].as_u64().unwrap());
        let payments: Vec<_> = payments
            .into_iter()
            .map(|p| serde_json::json!({"address": p.address, "amount_zat": p.amount_zat, "label": p.label, "memo": p.memo, "message": p.message}))
            .collect();
        assert_eq!(&payments, want);
        taken += 1;
    }
    assert!(taken >= 7 && refused >= 11, "{taken} {refused}");
}

fn details() -> SwapDetails {
    SwapDetails {
        provider: "near-intents".into(),
        deposit_address: "t1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe".into(),
        deposit_memo: String::new(),
        reference: String::new(),
        quoted: "9.98".into(),
    }
}

/// `owed` reaches the wallet and `quoted` the app; each is refused by its
/// sender when the wallet did not declare `lifecycle`.
#[test]
fn owed_and_quoted_cross_with_lifecycle_only() {
    let (mut a, mut w) = lifecycle_pair(153);
    let req = SwapPaymentRequest { expires: EXPIRES, owed: "10".into(), ..swap_req(10) };
    let (sid, f) = a.request_swap_payment(&req, &mut rng()).unwrap();
    let got = w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    assert_eq!(got, Event::SwapPaymentRequest(SwapPaymentRequest { request_id: sid, ..req.clone() }));
    let res = SwapPaymentResult { quoted: "9.98".into(), ..swap_sent(sid) };
    let r = w.send_swap_result(&res).unwrap();
    assert_eq!(a.receive(&r.id, &r.frame, &mut rng()).unwrap(), Event::SwapPaymentResult(res.clone()));

    let (mut a, mut w) = swap_pair(154);
    let owed = SwapPaymentRequest { expires: 0, ..req };
    assert_eq!(a.request_swap_payment(&owed, &mut rng()).err(), Some(Error::LifecycleUnsupported));
    let (sid, f) = a.request_swap_payment(&swap_req(10), &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let res = SwapPaymentResult { request_id: sid, ..res };
    assert_eq!(w.send_swap_result(&res).err(), Some(Error::LifecycleUnsupported));
    assert_eq!(w.pending_requests(), &[sid], "a refused result leaves the request pending");
    let f = w.seal(T_SWAP_PAYMENT_RESULT, &res.encode(true).unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("trailing bytes")));
    let r = w.send_swap_result(&swap_sent(sid)).unwrap();
    assert!(matches!(a.receive(&r.id, &r.frame, &mut rng()), Ok(Event::SwapPaymentResult(_))));
}

/// The app asks about `rid`; the wallet's open query id.
fn asked(a: &mut Session, w: &mut Session, rid: [u8; 16], ids: &mut Seeded) -> [u8; 16] {
    let (qid, q) = a.query_request_status(rid, ids).unwrap();
    w.receive(&q.id, &q.frame, &mut rng()).unwrap();
    qid
}

/// State 7: for a request still pending, of either kind, after a restore
/// too; not for one answered or never received, nor without `lifecycle`.
#[test]
fn waiting_is_answered_only_for_a_pending_request() {
    let (mut a, mut w) = lifecycle_pair(155);
    let mut ids = Seeded([155; 32], 0);
    let (rid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let (sid, f) = a.request_swap_payment(&SwapPaymentRequest { expires: EXPIRES, ..swap_req(10) }, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let mut w = Session::from_bytes(&w.to_bytes().unwrap()).unwrap();
    for id in [rid, sid] {
        let qid = asked(&mut a, &mut w, id, &mut ids);
        let ans = rs(qid, id, RequestState::Waiting, 0, 0);
        let out = w.answer_request_status(&ans).unwrap();
        assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::RequestStatus(ans));
        assert!(a.pending_requests().contains(&id) && w.pending_requests().contains(&id));
    }
    // sealed while the request waited, opened after its result: ignored (§6.7)
    let (id, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let qid = asked(&mut a, &mut w, id, &mut ids);
    let late = w.answer_request_status(&rs(qid, id, RequestState::Waiting, 0, 0)).unwrap();
    let f = w.send_result(&broadcast(id)).unwrap();
    a.receive(&f.id, &f.frame, &mut rng()).unwrap();
    assert_eq!(a.pending_queries().len(), 1);
    assert_eq!(a.receive(&late.id, &late.frame, &mut rng()).unwrap(), Event::Ignored);
    assert!(a.pending_queries().is_empty(), "the query is answered");
    // answered, then never received
    let refused = Some(Error::State("waiting for a request that is not pending"));
    w.send_result(&broadcast(rid)).unwrap();
    let qid = asked(&mut a, &mut w, rid, &mut ids);
    assert_eq!(w.answer_request_status(&rs(qid, rid, RequestState::Waiting, 0, 0)).err(), refused);
    assert!(w.answer_request_status(&rs(qid, rid, RequestState::Broadcast, 9, 0)).is_ok(), "the query stays open");
    let (lost, _) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    let qid = asked(&mut a, &mut w, lost, &mut ids);
    assert_eq!(w.answer_request_status(&rs(qid, lost, RequestState::Waiting, 0, 0)).err(), refused);
    assert!(w.answer_request_status(&rs(qid, lost, RequestState::Unknown, 0, 0)).is_ok());

    // no `lifecycle`: refused by the sender, and by the receiver of one sent anyway
    let (mut a, mut w) = swap_pair(156);
    let (rid, f) = a.request_payment(&[spec(1, 10)], 0, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let qid = asked(&mut a, &mut w, rid, &mut ids);
    assert_eq!(w.answer_request_status(&rs(qid, rid, RequestState::Waiting, 0, 0)).err(), Some(Error::LifecycleUnsupported));
    let mut body = rs(qid, rid, RequestState::BuiltUnsent, 0, 0).encode(false).unwrap();
    body[32] = 7;
    let f = w.seal(T_REQUEST_STATUS_ANSWER, &body).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("request state")));
}

/// A swap's details recover a lost result; they are refused for a request
/// the session knows to be no swap, and from a wallet without `lifecycle`.
#[test]
fn a_status_answer_carries_a_lost_swap_result() {
    let (mut a, mut w) = lifecycle_pair(157);
    let mut ids = Seeded([157; 32], 0);
    let (sid, f) = a.request_swap_payment(&SwapPaymentRequest { expires: EXPIRES, ..swap_req(10) }, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    // signing begun: no result yet, and in doubt
    let unsent = |qid| RequestStatusAnswer { swap: Some(details()), ..rs(qid, sid, RequestState::BuiltUnsent, 0, 0) };
    let qid = asked(&mut a, &mut w, sid, &mut ids);
    let out = w.answer_request_status(&unsent(qid)).unwrap();
    assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::RequestStatus(unsent(qid)));
    let _lost = w.send_swap_result(&swap_sent(sid)).unwrap();
    for swap in [Some(details()), None] {
        let qid = asked(&mut a, &mut w, sid, &mut ids);
        let ans = RequestStatusAnswer { swap, ..rs(qid, sid, RequestState::Mined, 9, 7) };
        let out = w.answer_request_status(&ans).unwrap();
        assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::RequestStatus(ans));
    }
    // a payment request pending here is no swap; without the details it is answered
    let no_swap = Some(Error::Malformed("swap details for a request that is no swap"));
    let (rid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let qid = asked(&mut a, &mut w, rid, &mut ids);
    let ans = RequestStatusAnswer { swap: Some(details()), ..rs(qid, rid, RequestState::BuiltUnsent, 0, 0) };
    assert_eq!(w.answer_request_status(&ans).err(), no_swap);
    // sent anyway, the app refuses it and still waits for the answer
    let f = w.seal(T_REQUEST_STATUS_ANSWER, &ans.encode(true).unwrap()).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), no_swap);
    let out = w.answer_request_status(&RequestStatusAnswer { swap: None, ..ans.clone() }).unwrap();
    assert_eq!(a.receive(&out.id, &out.frame, &mut rng()).unwrap(), Event::RequestStatus(RequestStatusAnswer { swap: None, ..ans }));
    // a wallet that takes no swaps has none, whatever became of the request
    let (pa, pw) = pair_hellos(158, WalletHello { caps: LIFECYCLE_CAPS & !CAP_SWAPS, ..wh() }, ah());
    let (mut a, mut w) = (pa.session, pw.session);
    let (rid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    w.send_result(&broadcast(rid)).unwrap();
    let qid = asked(&mut a, &mut w, rid, &mut ids);
    let ans = RequestStatusAnswer { swap: Some(details()), ..rs(qid, rid, RequestState::Mined, 9, 7) };
    assert_eq!(w.answer_request_status(&ans).err(), no_swap);
    // without `lifecycle`
    let (mut a, mut w) = swap_pair(159);
    let (sid, f) = a.request_swap_payment(&swap_req(10), &mut ids).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    let qid = asked(&mut a, &mut w, sid, &mut ids);
    let ans = RequestStatusAnswer { swap: Some(details()), ..rs(qid, sid, RequestState::BuiltUnsent, 0, 0) };
    assert_eq!(w.answer_request_status(&ans).err(), Some(Error::LifecycleUnsupported));
}

/// PairingConfirmed (§6.7): reported once, ignored again; only from a wallet that declared `lifecycle`, with an empty body.
#[test]
fn the_wallet_confirms_the_pairing() {
    let (mut a, mut w) = lifecycle_pair(160);
    assert!(!a.wallet_confirmed() && !w.wallet_confirmed());
    for want in [Event::PairingConfirmed, Event::Ignored, Event::Ignored] {
        let f = w.confirm_pairing().unwrap();
        assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).unwrap(), want);
        assert!(a.wallet_confirmed());
        a = Session::from_bytes(&a.to_bytes().unwrap()).unwrap();
        assert!(a.wallet_confirmed(), "read from the saved state");
    }
    // the wallet's side does not claim it, and an app does not send it
    let (_, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut rng()).unwrap();
    w.receive(&f.id, &f.frame, &mut rng()).unwrap();
    assert!(!w.wallet_confirmed());
    assert_eq!(a.confirm_pairing().err(), Some(Error::WrongDirection));
    let f = a.seal(T_PAIRING_CONFIRMED, &[]).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::WrongDirection));
    let f = w.seal(T_PAIRING_CONFIRMED, &[0]).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Malformed("trailing bytes")));
    // without `lifecycle`: neither side
    let (mut a, mut w) = swap_pair(161);
    assert_eq!(w.confirm_pairing().err(), Some(Error::LifecycleUnsupported));
    let f = w.seal(T_PAIRING_CONFIRMED, &[]).unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::LifecycleUnsupported));
}

/// `wallet_confirmed` is true from the first frame that opens and not
/// before: whatever id it came at, whatever its body, in every epoch.
#[test]
fn any_frame_of_the_wallet_confirms_the_pairing() {
    // nothing the app does itself, nor a frame that does not open
    let (mut a, mut w) = lifecycle_pair(162);
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    a.withdraw_request(&[0; 16]).unwrap_err();
    let first = w.confirm_pairing().unwrap();
    let mut bad = first.frame.clone();
    bad[9] ^= 1;
    assert_eq!(a.receive(&first.id, &bad, &mut rng()).err(), Some(Error::Crypto));
    assert_eq!(a.receive(&offer.id, &offer.frame, &mut rng()).err(), Some(Error::Crypto));
    a = Session::from_bytes(&a.to_bytes().unwrap()).unwrap();
    assert!(!a.wallet_confirmed());
    // a later id first: confirmed, so neither the PairingConfirmed skipped
    // over nor a repeat of it says anything new
    let later = w.seal(0x7F, &[]).unwrap(); // a body of no known type
    assert!(a.receive(&later.id, &later.frame, &mut rng()).is_err());
    assert!(a.wallet_confirmed(), "a frame opened, whatever its body");
    a = Session::from_bytes(&a.to_bytes().unwrap()).unwrap();
    let again = w.confirm_pairing().unwrap();
    assert_eq!(a.receive(&again.id, &again.frame, &mut rng()).unwrap(), Event::Ignored);
    assert_eq!(a.receive(&first.id, &first.frame, &mut rng()).unwrap(), Event::Ignored);
    assert!(a.wallet_confirmed());
    // skipped over in epoch 0 and opened from epoch 1
    let (mut a, mut w) = lifecycle_pair(169);
    let first = w.confirm_pairing().unwrap();
    let offer = w.start_rekey(NOW, &mut rng()).unwrap();
    a.receive(&offer.id, &offer.frame, &mut rng()).unwrap();
    assert_eq!((a.epoch(), a.receive(&first.id, &first.frame, &mut rng()).unwrap()), (1, Event::Ignored));

    // epoch 1 before any frame of it: reached by the wallet's accept, and by its offer
    let (mut a, mut w) = lifecycle_pair(163);
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    assert!(!a.wallet_confirmed());
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    assert!(a.epoch() == 1 && a.cur.recv.n == 0 && a.wallet_confirmed());
    assert!(!w.wallet_confirmed());
    let f = w.confirm_pairing().unwrap();
    assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored);
    let (mut a, mut w) = lifecycle_pair(164);
    let offer = w.start_rekey(NOW, &mut rng()).unwrap();
    a.receive(&offer.id, &offer.frame, &mut rng()).unwrap();
    assert!(a.epoch() == 1 && a.cur.recv.n == 0 && a.wallet_confirmed());
    a = Session::from_bytes(&a.to_bytes().unwrap()).unwrap();
    assert!(a.wallet_confirmed());
    a.revoke().unwrap();
    assert!(!a.wallet_confirmed());
}

/// §5.4: the wallet accepts a rekey, sends a result in epoch 1 and revokes
/// in epoch 0, the app's last known one. The app obtains the result before
/// the session ends, also when it stops between the two.
#[test]
fn a_revoke_behind_a_result_waits_for_it() {
    for dies in [false, true] {
        let (mut a, mut w) = lifecycle_pair(165);
        let mut ids = Seeded([165; 32], 0);
        let mut sent = Vec::new();
        for _ in 0..2 {
            let (rid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
            w.receive(&f.id, &f.frame, &mut rng()).unwrap();
            sent.push(rid);
        }
        let offer = a.start_rekey(NOW, &mut rng()).unwrap();
        let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
        let mut mailbox = vec![acc];
        // a rekey the wallet starts meanwhile does not move the app off epoch 0
        mailbox.push(w.start_rekey(NOW, &mut rng()).unwrap());
        mailbox.push(w.send_result(&broadcast(sent[0])).unwrap());
        mailbox.push(w.send_result(&broadcast(sent[1])).unwrap());
        mailbox.push(w.revoke().unwrap());
        let get = |id: &[u8; 16]| mailbox.iter().find(|o| o.id == *id).cloned();

        let f = get(&a.poll_lists(1).current[0]).unwrap();
        assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
        assert_eq!(a.accept_revoke().err(), Some(Error::State("no unread revoke")));
        let before = a.to_bytes().unwrap();
        let rv = get(&a.poll_lists(1).previous[0]).unwrap();
        for _ in 0..2 {
            assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
            assert_eq!((a.to_bytes().unwrap(), a.is_revoked()), (before.clone(), false), "unchanged, the Revoke unread");
        }
        if dies {
            a = Session::from_bytes(&before).unwrap();
            assert_eq!(a.accept_revoke().err(), Some(Error::State("no unread revoke")));
            assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
        }
        // nothing is sent any more, whatever its type
        let gone = Some(Error::State("the peer revoked"));
        assert_eq!(a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).err(), gone);
        assert_eq!(a.withdraw_request(&sent[0]).err(), gone);
        assert_eq!(a.query_request_status(sent[0], &mut ids).err(), gone);
        assert_eq!(a.start_rekey(NOW, &mut ids).err(), gone);
        assert_eq!(a.revoke().err(), gone);
        assert_eq!(a.to_bytes().unwrap(), before, "a refused send changes nothing");
        let mut read = Vec::new();
        while let Some(f) = get(&a.poll_lists(1).current[0]) {
            read.push(a.receive(&f.id, &f.frame, &mut rng()).unwrap());
        }
        let want = [Event::Ignored, Event::PaymentResult(broadcast(sent[0])), Event::PaymentResult(broadcast(sent[1]))];
        assert_eq!(read, want);
        assert_eq!((a.epoch(), a.pending_requests().len()), (1, 0));
        a.accept_revoke().unwrap();
        assert!(a.is_revoked() && a.poll_lists(4) == PollIds::default());
        assert_eq!(a.accept_revoke().err(), Some(Error::Revoked));
    }
}

/// §5.4: a side that accepted a rekey and reads its peer's Revoke behind an
/// unread id sends nothing in the previous epoch either: the offer sent again
/// draws no accept, and its own Revoke is refused.
#[test]
fn nothing_is_sent_in_any_epoch_after_a_revoke_behind() {
    for app_accepts in [false, true] {
        let (app, wallet) = lifecycle_pair(171);
        let (mut offers, mut accepts) = if app_accepts { (wallet, app) } else { (app, wallet) };
        if app_accepts {
            let f = offers.confirm_pairing().unwrap();
            accepts.receive(&f.id, &f.frame, &mut rng()).unwrap();
        }
        let c1 = offers.start_rekey(NOW, &mut rng()).unwrap();
        let Event::Rekeyed { reply: Some(_lost), .. } = accepts.receive(&c1.id, &c1.frame, &mut rng()).unwrap() else { panic!() };
        let c2 = offers.start_rekey(NOW + REKEY_RESEND_SECS, &mut rng()).unwrap();
        let c3 = offers.start_rekey(NOW + 2 * REKEY_RESEND_SECS, &mut rng()).unwrap();
        let rv = offers.revoke().unwrap();
        // honest: until the Revoke is read, the offer draws the accept again
        let mut live = Session::from_bytes(&accepts.to_bytes().unwrap()).unwrap();
        let Event::Rekeyed { reply: Some(_), .. } = live.receive(&c2.id, &c2.frame, &mut rng()).unwrap() else { panic!() };
        assert!(live.revoke().is_ok());

        assert_eq!(accepts.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
        let gone = Some(Error::State("the peer revoked"));
        let before = accepts.to_bytes().unwrap();
        assert_eq!(accepts.revoke().err(), gone);
        assert_eq!(accepts.start_rekey(NOW, &mut rng()).err(), gone);
        assert_eq!(accepts.to_bytes().unwrap(), before, "a refused send changes nothing");
        // from its stored key, and again
        for f in [&c3, &c2] {
            assert_eq!(accepts.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored);
        }
        assert_eq!(accepts.revoke().err(), gone);
        assert!(!accepts.is_revoked());
        accepts.accept_revoke().unwrap();
        assert_eq!(accepts.revoke().err(), Some(Error::Revoked));
    }
}

/// A request the re-check drops was never received: withdrawn, it is asked
/// about and answered Unknown, and refused when it arrives again (§6.7).
#[test]
fn a_dropped_request_is_withdrawn_as_one_never_received() {
    let (mut a, mut w) = lifecycle_pair(170);
    let mut ids = Seeded([170; 32], 0);
    let (rid, good) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
    let mut body = rid.to_vec();
    let uri = format!("zcash:{}?amount=0.0000001&memo=_w", test_ua(1));
    body.extend_from_slice(&(uri.len() as u16).to_be_bytes());
    body.extend_from_slice(uri.as_bytes());
    body.extend_from_slice(&EXPIRES.to_be_bytes());
    let f = a.seal(T_PAYMENT_REQUEST, &body).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).err(), Some(Error::Memo("not text")));
    let f = a.withdraw_request(&rid).unwrap();
    assert_eq!(w.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::Ignored);
    let qid = asked(&mut a, &mut w, rid, &mut ids);
    assert!(w.answer_request_status(&rs(qid, rid, RequestState::Unknown, 0, 0)).is_ok());
    assert_eq!(w.receive(&good.id, &good.frame, &mut rng()).err(), Some(Error::Malformed("duplicate request id")));
}

/// A Revoke of the current epoch ends the session at once, one read at a
/// skipped id of the previous epoch waits like the next one, and a Revoke
/// with a body is refused in either epoch.
#[test]
fn revokes_by_epoch() {
    let (mut a, mut w) = lifecycle_pair(166);
    let rv = w.revoke().unwrap();
    assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::Revoked);
    assert!(a.is_revoked());

    let (mut a, mut w) = lifecycle_pair(167);
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    let mut prev = w.prev.clone().unwrap();
    let with_body = crate::session::seal_in_for_test(&mut prev, T_REVOKE, &[1]);
    let skipped = crate::session::seal_in_for_test(&mut prev, T_REVOKE, &[]);
    let last = crate::session::seal_in_for_test(&mut prev, 0x7F, &[]);
    assert!(a.receive(&last.id, &last.frame, &mut rng()).is_err());
    assert_eq!(a.poll_lists(1).stored, [with_body.id, skipped.id]);
    assert_eq!(a.receive(&with_body.id, &with_body.frame, &mut rng()).err(), Some(Error::Malformed("revoke body")));
    assert_eq!(a.receive(&skipped.id, &skipped.frame, &mut rng()).unwrap(), Event::RevokeBehind);
    assert_eq!(a.poll_lists(1).stored, [skipped.id], "still there to read");
    // a Revoke of the current epoch, nothing before it unread, while the other waits
    let now = w.seal(T_REVOKE, &[]).unwrap();
    assert_eq!(a.receive(&now.id, &now.frame, &mut rng()).unwrap(), Event::Revoked);
    assert_eq!(a.accept_revoke().err(), Some(Error::Revoked));
}

/// §5.4 in one epoch: a poll that reads the Revoke but came too early for
/// the frames before it (a result; an accept, and a result of the epoch it
/// starts) leaves them to be read.
#[test]
fn a_revoke_past_an_unread_id_waits_for_it() {
    let (mut a, mut w) = lifecycle_pair(171);
    let mut ids = Seeded([171; 32], 0);
    let mut ask = |a: &mut Session, w: &mut Session| {
        let (rid, f) = a.request_payment(&[spec(1, 10)], EXPIRES, &mut ids).unwrap();
        w.receive(&f.id, &f.frame, &mut rng()).unwrap();
        rid
    };
    let (one, two) = (ask(&mut a, &mut w), ask(&mut a, &mut w));
    let sent = [w.send_result(&broadcast(one)).unwrap(), w.send_result(&broadcast(two)).unwrap()];
    let rv = w.revoke().unwrap();
    let before = a.to_bytes().unwrap();
    for _ in 0..2 {
        assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
        assert_eq!((a.to_bytes().unwrap(), a.is_revoked()), (before.clone(), false));
    }
    assert_eq!(a.start_rekey(NOW, &mut rng()).err(), Some(Error::State("the peer revoked")));
    assert_eq!(a.poll_lists(3).current, [sent[0].id, sent[1].id, rv.id]);
    // one of the two is lost: the Revoke still waits, and the host ends it
    let mut b = Session::from_bytes(&before).unwrap();
    assert_eq!(b.receive(&sent[1].id, &sent[1].frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(two)));
    assert_eq!(b.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
    b.accept_revoke().unwrap();
    // both read: nothing is behind the Revoke any longer
    for (f, rid) in sent.iter().zip([one, two]) {
        assert_eq!(a.receive(&f.id, &f.frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(rid)));
    }
    assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::Revoked);
    assert!(a.is_revoked());

    // the wallet's accept unread: the Revoke is of the epoch it leaves
    let (mut a, mut w) = lifecycle_pair(172);
    let rid = ask(&mut a, &mut w);
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    let result = w.send_result(&broadcast(rid)).unwrap();
    let rv = w.revoke().unwrap();
    assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
    assert_eq!(a.receive(&acc.id, &acc.frame, &mut rng()).unwrap(), Event::Rekeyed { epoch: 1, reply: None });
    assert_eq!(a.receive(&result.id, &result.frame, &mut rng()).unwrap(), Event::PaymentResult(broadcast(rid)));
    assert_eq!(a.receive(&rv.id, &rv.frame, &mut rng()).unwrap(), Event::RevokeBehind);
    a.accept_revoke().unwrap();
}

/// `poll_lists` holds the ids of `poll_ids`, each once, apart by epoch and
/// by whether a key is stored for it.
#[test]
fn poll_lists_tell_next_ids_from_stored_ones() {
    let (mut a, mut w) = lifecycle_pair(168);
    let f: Vec<_> = (0..3).map(|_| w.confirm_pairing().unwrap()).collect();
    let l = a.poll_lists(3);
    assert_eq!((l.current, l.previous.len(), l.stored.len()), (f.iter().map(|x| x.id).collect(), 0, 0));
    a.receive(&f[2].id, &f[2].frame, &mut rng()).unwrap();
    assert_eq!(a.poll_lists(0), PollIds { stored: vec![f[0].id, f[1].id], ..PollIds::default() });
    let offer = a.start_rekey(NOW, &mut rng()).unwrap();
    let Event::Rekeyed { reply: Some(acc), .. } = w.receive(&offer.id, &offer.frame, &mut rng()).unwrap() else { panic!() };
    a.receive(&acc.id, &acc.frame, &mut rng()).unwrap();
    let g: Vec<_> = (0..2).map(|_| w.confirm_pairing().unwrap()).collect();
    a.receive(&g[1].id, &g[1].frame, &mut rng()).unwrap();
    for window in [0, 1, 4, 1000] {
        let l = a.poll_lists(window);
        let n = window.min(MAX_SKIP + 1) as usize;
        assert_eq!((l.current.len(), l.previous.len()), (n, n));
        assert_eq!(l.stored, [g[0].id, f[0].id, f[1].id]);
        let mut all = [l.current, l.previous, l.stored].concat();
        let mut want = a.poll_ids(window);
        assert_eq!(want.len(), all.len());
        all.sort();
        want.sort();
        assert_eq!(all, want);
    }
}
