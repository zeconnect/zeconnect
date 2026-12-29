//! App and wallet pair, request, answer, rekey and revoke through the mailbox
//! over HTTP; neither side touches the other's memory.


use zeconnect::crypto::OsEntropy;
use zeconnect::handshake::{AppPairing, WalletPairing};
mod support;

use zeconnect::offer::Route;
use zeconnect::ohttp::{GATEWAY_PATH, Op};

fn route() -> Route {
    Route {
        relay: "https://relay.example".into(),
        ohttp_relay: "https://ohttp.example".into(),
        keys_hash: [5; 32],
    }
}
use zeconnect::messages::*;
use zeconnect::payment::PaymentSpec;
use zeconnect::session::{Event, Session};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;

/// One party's mailbox client over the gateway.
struct Http(support::Client);
impl Http {
    fn put(&self, id: &[u8; 16], frame: &[u8]) {
        assert_eq!(self.0.call(Op::Put, id, frame).0, 201);
    }
    fn get(&self, id: &[u8; 16]) -> Option<Vec<u8>> {
        let (status, body) = self.0.call(Op::Get, id, &[]);
        (status == 200).then_some(body)
    }
    fn delete(&self, id: &[u8; 16]) {
        assert_eq!(self.0.call(Op::Delete, id, &[]).0, 204);
    }
    /// GET then DELETE: these readers hold what they fetched in memory.
    fn take(&self, id: &[u8; 16]) -> Option<Vec<u8>> {
        let f = self.get(id)?;
        self.delete(id);
        Some(f)
    }
    /// Polls the session's ids once; takes the first frame found.
    fn poll(&self, s: &Session) -> Option<([u8; 16], Vec<u8>)> {
        s.poll_ids(4).into_iter().find_map(|id| self.take(&id).map(|f| (id, f)))
    }
}

fn serve() -> Http {
    Http(support::Client::new(&support::serve(1000)))
}

/// Pairs over `net`; returns (app, wallet) sessions.
fn pair(net: &Http) -> (Session, Session) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut rng = OsEntropy;
    let ah = AppHello { app_name: "Example App".into(), max_zat: 50_000_000, return_link: None };
    let route = Route { keys_hash: net.0.hash, ..route() };
    let (mut app, m0) = AppPairing::new(&route, ah, now, 120, &mut rng).unwrap();
    net.put(&m0.id, &m0.frame);
    let wh = WalletHello { wallet_name: "Example Wallet".into(), network: Network::Test, caps: CAP_MULTI_RECIPIENT | CAP_NU63, max_payments: 0 };
    let mut wp = WalletPairing::from_offer_text(&app.offer_text().unwrap(), now, wh).unwrap();
    // the wallet encapsulates under the hash the offer carries
    let wallet_net = Http(support::Client { hash: wp.route().keys_hash, ..support::Client::new(&net.0.url.replace(GATEWAY_PATH, "")) });
    let m1 = wp.on_msg0(&wallet_net.take(&wp.msg0_id()).unwrap(), now, &mut rng).unwrap();
    wallet_net.put(&m1.id, &m1.frame);
    let (pa, m2) = app.on_msg1(&net.take(&app.msg1_id()).unwrap(), now, &mut rng).unwrap();
    net.put(&m2.id, &m2.frame);
    let pw = wp.on_msg2(&wallet_net.take(&wp.msg2_id()).unwrap(), now).unwrap();
    (pa.session, pw.session)
}

fn orchard(b: u8) -> String {
    unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([b; 43]))])
        .unwrap()
        .encode(&NetworkType::Test)
}

/// The answer to the reader's GET is lost after the directory sent it. The
/// frame is still there; the reader fetches it again and gets the request
/// once. A reader that crashed after processing, and feeds the same frame
/// again, is refused with its state unchanged; so is a replayer who stores
/// the frame again after the DELETE.
#[test]
fn lost_get_answer_loses_nothing_and_a_second_copy_is_refused() {
    let net = serve();
    let (mut a, mut w) = pair(&net);
    let mut rng = OsEntropy;
    let (rid, f) = a
        .request_payment(&[PaymentSpec { address: orchard(1), amount_zat: 7, label: None, transparent: false }], 0, &mut rng)
        .unwrap();
    net.put(&f.id, &f.frame);
    assert!(w.poll_ids(4).contains(&f.id));
    let _lost = net.get(&f.id).unwrap(); // the answer never reached the reader
    let frame = net.get(&f.id).expect("the frame survives a GET");
    let Event::PaymentRequest { request_id, .. } = w.receive(&f.id, &frame, &mut rng).unwrap() else { panic!() };
    assert_eq!(request_id, rid);
    let saved = w.to_bytes().unwrap();
    // crash after the session was saved, before the DELETE: the same frame again
    let mut w = Session::from_bytes(&saved).unwrap();
    assert_eq!(w.receive(&f.id, &frame, &mut rng).err(), Some(zeconnect::Error::Crypto));
    assert_eq!(w.to_bytes().unwrap(), saved, "a refused copy leaves the session unchanged");
    assert!(!w.poll_ids(4).contains(&f.id), "a consumed id is not polled again");
    assert!(w.pending_requests() == [rid]);
    net.delete(&f.id);
    assert!(net.get(&f.id).is_none());
    net.delete(&f.id); // retried DELETE
    // the id is free again at the directory; the session refuses the old frame
    net.put(&f.id, &frame);
    assert_eq!(w.receive(&f.id, &frame, &mut rng).err(), Some(zeconnect::Error::Crypto));
    assert_eq!(w.to_bytes().unwrap(), saved);
    // honest: the next frame still arrives
    let res = PaymentResult { request_id: rid, status: ResultStatus::Declined, txid: [0; 32], reason: String::new() };
    let r = w.send_result(&res).unwrap();
    net.put(&r.id, &r.frame);
    let (id, frame) = net.poll(&a).unwrap();
    assert_eq!(a.receive(&id, &frame, &mut rng).unwrap(), Event::PaymentResult(res));
}

#[test]
fn pair_pay_rekey_revoke_over_http() {
    let net = serve();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut rng = OsEntropy;

    // app shows the offer; wallet "scans" the text
    let ah = AppHello { app_name: "Example App".into(), max_zat: 50_000_000, return_link: None };
    let route = Route { keys_hash: net.0.hash, ..route() };
    let (mut app, m0) = AppPairing::new(&route, ah, now, 120, &mut rng).unwrap();
    net.put(&m0.id, &m0.frame);
    let wh = WalletHello { wallet_name: "Example Wallet".into(), network: Network::Test, caps: CAP_MULTI_RECIPIENT | CAP_NU63, max_payments: 0 };
    let mut wp = WalletPairing::from_offer_text(&app.offer_text().unwrap(), now, wh).unwrap();
    // the wallet encapsulates under the hash the offer carries
    let wallet_net = Http(support::Client { hash: wp.route().keys_hash, ..support::Client::new(&net.0.url.replace(GATEWAY_PATH, "")) });
    let m1 = wp.on_msg0(&wallet_net.take(&wp.msg0_id()).unwrap(), now, &mut rng).unwrap();
    wallet_net.put(&m1.id, &m1.frame);
    let (pa, m2) = app.on_msg1(&net.take(&app.msg1_id()).unwrap(), now, &mut rng).unwrap();
    net.put(&m2.id, &m2.frame);
    let pw = wp.on_msg2(&wallet_net.take(&wp.msg2_id()).unwrap(), now).unwrap();
    assert_eq!(pa.confirmation_code, pw.confirmation_code);
    let (mut a, mut w) = (pa.session, pw.session);

    // one request paying two payees in one transaction
    let ua = |b: u8| {
        unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([b; 43]))])
            .unwrap()
            .encode(&NetworkType::Test)
    };
    let (rid, f) = a
        .request_payment(&[PaymentSpec { address: ua(1), amount_zat: 1_250_000, label: Some("Ana".into()), transparent: false },
            PaymentSpec { address: ua(2), amount_zat: 3_000_000, label: None, transparent: false }], 0, &mut rng)
        .unwrap();
    net.put(&f.id, &f.frame);
    let (id, frame) = net.poll(&w).unwrap();
    let Event::PaymentRequest { request_id, payments, .. } = w.receive(&id, &frame, &mut rng).unwrap() else { panic!() };
    assert_eq!((request_id, payments.len()), (rid, 2));
    assert_eq!(payments[0].label.as_deref(), Some("Ana"));
    let res = PaymentResult { request_id: rid, status: ResultStatus::Broadcast, txid: [0x5a; 32], reason: String::new() };
    let r = w.send_result(&res).unwrap();
    net.put(&r.id, &r.frame);
    let (id, frame) = net.poll(&a).unwrap();
    assert_eq!(a.receive(&id, &frame, &mut rng).unwrap(), Event::PaymentResult(res));

    // rekey, then revoke
    let o = w.start_rekey(now, &mut rng).unwrap();
    net.put(&o.id, &o.frame);
    let (id, frame) = net.poll(&a).unwrap();
    let Event::Rekeyed { epoch: 1, reply: Some(acc) } = a.receive(&id, &frame, &mut rng).unwrap() else { panic!() };
    net.put(&acc.id, &acc.frame);
    let (id, frame) = net.poll(&w).unwrap();
    assert!(matches!(w.receive(&id, &frame, &mut rng).unwrap(), Event::Rekeyed { epoch: 1, .. }));
    let rv = a.revoke().unwrap();
    net.put(&rv.id, &rv.frame);
    let (id, frame) = net.poll(&w).unwrap();
    // sealed in epoch 0: the wallet reads what may wait in epoch 1, then ends (§5.4)
    assert_eq!(w.receive(&id, &frame, &mut rng).unwrap(), Event::RevokeBehind);
    let waiting = w.poll_lists(65);
    assert_eq!(waiting.current.len(), 65);
    assert!(waiting.current.iter().chain(&waiting.stored).all(|id| net.get(id).is_none()));
    w.accept_revoke().unwrap();
    assert!(net.poll(&w).is_none() && net.poll(&a).is_none());
}
