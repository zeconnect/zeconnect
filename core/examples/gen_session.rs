//! Writes random session runs as JSON for the session differential lane
//! (diff/session_ref.py): both sides of a paired session send, and frames
//! reach the other side in order, out of order, twice, altered, under
//! another frame's id, or never. Every frame sent and every outcome of
//! `Session::receive` is recorded, with each random draw a send or a
//! receive consumed, and `caps`, the wallet's capabilities.
//!
//! In every other run the wallet declares `lifecycle` (§6.7): it confirms the
//! pairing before it sends or reads anything else, the app asks for a
//! payment once a frame of the wallet has opened, and withdraws requests the
//! wallet holds, has answered or has not received. A withdrawn request is
//! answered with status 2. The wallet answers every request it received
//! before it sends a Revoke. A side that opens a Revoke of the previous
//! epoch, or one past an unread id, sends nothing more, reads what waits and
//! then ends the session, an "end" step (§5.4). The last runs go
//! through each of these in a fixed order, and through a rekey offer sent
//! again before the Revoke.
//!
//! cargo run --example gen_session --features fuzzing -- <runs> > runs.json

use serde_json::{Value, json};
use zeconnect::crypto::{Entropy, sha256};
use zeconnect::handshake::{AppPairing, WalletPairing};
use zeconnect::messages::{AppHello, CAP_LIFECYCLE, CAP_NU63, CAP_QUERIES, Network, PaymentResult, ResultStatus, WalletHello};
use zeconnect::payment::PaymentSpec;
use zeconnect::session::{
    Event, MAX_SKIP, REKEY_RESEND_SECS, Session, T_PAIRING_CONFIRMED, T_PAYMENT_REQUEST, T_PAYMENT_RESULT, T_REKEY_OFFER,
    T_REQUEST_WITHDRAW, T_REVOKE,
};
use zeconnect::{Error, Outgoing};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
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
    fn take(&mut self) -> Vec<String> {
        self.draws.drain(..).map(hex::encode).collect()
    }
}

/// The run's own choices, apart from the protocol's draws.
struct Dice([u8; 32], u64);
impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        let b = sha256(&[&self.0, &self.1.to_be_bytes()]);
        self.1 += 1;
        u64::from_be_bytes(b[..8].try_into().unwrap()) % n
    }
}

/// A testnet UA with one Orchard receiver (§6.2 rule 1).
fn orchard(b: u8) -> String {
    unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard([b; 43]))]).unwrap().encode(&NetworkType::Test)
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn outcome(r: &Result<Event, Error>) -> String {
    match r {
        Ok(Event::PaymentRequest { .. }) => "request".into(),
        Ok(Event::PaymentResult(_)) => "result".into(),
        Ok(Event::RequestWithdrawn { .. }) => "withdraw".into(),
        Ok(Event::PairingConfirmed) => "confirmed".into(),
        Ok(Event::Rekeyed { epoch, reply }) => format!("rekeyed {epoch} {}", if reply.is_some() { "reply" } else { "-" }),
        Ok(Event::Ignored) => "ignored".into(),
        Ok(Event::RevokeBehind) => "ending".into(),
        Ok(Event::Revoked) => "revoked".into(),
        Ok(_) => "other".into(),
        Err(e) => format!("{e:?}").split('(').next().unwrap().to_string(),
    }
}

const APP: usize = 0;
const WALLET: usize = 1;
const NAME: [&str; 2] = ["app", "wallet"];
const NOW: u64 = 1_800_000_000;

/// A frame sent toward a side.
struct Frame {
    out: Outgoing,
    /// Fetched once, or lost: no longer picked as a waiting frame.
    tried: bool,
    /// Opened and deleted, or lost. One fetched too early to open is not.
    gone: bool,
}

struct Side {
    s: Session,
    rng: Rec,
    inbox: Vec<Frame>,
    /// A Revoke was read and stays unread (§5.4), and its id.
    ending: bool,
    revoke_id: [u8; 16],
}

impl Side {
    fn sends(&self) -> bool {
        !self.s.is_revoked() && !self.ending
    }
}

struct Run {
    root: [u8; 32],
    caps: u32,
    sides: [Side; 2],
    steps: Vec<Value>,
    /// Wallet: requests without a result, and whether each is withdrawn.
    received: Vec<([u8; 16], bool)>,
    /// The wallet has sent its PairingConfirmed, or declared no `lifecycle`.
    confirmed: bool,
}

impl Run {
    fn new(seed: &[u8; 32], lifecycle: bool) -> Run {
        let route = zeconnect::offer::Route {
            relay: "https://relay.example".into(),
            ohttp_relay: "https://ohttp.example".into(),
            keys_hash: [9; 32],
        };
        let caps = CAP_NU63 | if lifecycle { CAP_LIFECYCLE | CAP_QUERIES } else { 0 };
        let ah = AppHello { app_name: "Example App".into(), max_zat: 21_000_000 * 100_000_000, return_link: None };
        let wh = WalletHello { wallet_name: "Example Wallet".into(), network: Network::Test, caps, max_payments: 0 };
        let mut ra = Rec { seed: sha256(&[seed, b"app"]), ctr: 0, draws: vec![] };
        let mut rw = Rec { seed: sha256(&[seed, b"wallet"]), ctr: 0, draws: vec![] };
        let (mut ap, m0) = AppPairing::new(&route, ah, NOW, 120, &mut ra).unwrap();
        let mut wp = WalletPairing::from_offer_text(&ap.offer_text().unwrap(), NOW, wh).unwrap();
        let m1 = wp.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
        let (pa, m2) = ap.on_msg1(&m1.frame, NOW, &mut ra).unwrap();
        let pw = wp.on_msg2(&m2.frame, NOW).unwrap();
        let root = pa.session.root_for_diff();
        assert_eq!(root, pw.session.root_for_diff());
        ra.take();
        rw.take();
        let side = |s, rng| Side { s, rng, inbox: vec![], ending: false, revoke_id: [0; 16] };
        Run {
            root,
            caps,
            sides: [side(pa.session, ra), side(pw.session, rw)],
            steps: vec![],
            received: vec![],
            confirmed: !lifecycle,
        }
    }

    fn lifecycle(&self) -> bool {
        self.caps & CAP_LIFECYCLE != 0
    }

    /// Records what side `x` sealed and puts it in the other side's inbox.
    /// A send the core refused is no step.
    fn sent(&mut self, x: usize, ty: u8, out: Result<Outgoing, Error>) {
        let draws = self.sides[x].rng.take();
        let Ok(out) = out else { return };
        self.steps.push(json!({"op": "send", "side": NAME[x], "type": ty, "id": h(&out.id), "frame": h(&out.frame), "draws": draws}));
        self.sides[1 - x].inbox.push(Frame { out, tried: false, gone: false });
    }

    fn request(&mut self, payee: u8, amount_zat: u64) {
        if self.lifecycle() && !self.sides[APP].s.wallet_confirmed() {
            return;
        }
        let expires = if self.lifecycle() { NOW + 900 } else { 0 };
        let spec = PaymentSpec { address: orchard(payee), amount_zat, label: None, transparent: false };
        let a = &mut self.sides[APP];
        let out = a.s.request_payment(&[spec], expires, &mut a.rng).map(|(_, o)| o);
        self.sent(APP, T_PAYMENT_REQUEST, out);
    }

    fn withdraw(&mut self, request_id: [u8; 16]) {
        let out = self.sides[APP].s.withdraw_request(&request_id);
        self.sent(APP, T_REQUEST_WITHDRAW, out);
    }

    fn confirm(&mut self) {
        let out = self.sides[WALLET].s.confirm_pairing();
        self.confirmed = true;
        self.sent(WALLET, T_PAIRING_CONFIRMED, out);
    }

    /// The wallet answers its `k`th open request.
    fn answer(&mut self, k: usize) {
        let (request_id, withdrawn) = self.received.remove(k);
        let status = if withdrawn { ResultStatus::NotBuilt } else { ResultStatus::Declined };
        let out = self.sides[WALLET].s.send_result(&PaymentResult { request_id, status, txid: [0; 32], reason: String::new() });
        self.sent(WALLET, T_PAYMENT_RESULT, out);
    }

    fn rekey(&mut self, x: usize, now: u64) {
        let side = &mut self.sides[x];
        let out = side.s.start_rekey(now, &mut side.rng);
        self.sent(x, T_REKEY_OFFER, out);
    }

    fn revoke(&mut self, x: usize) {
        while x == WALLET && !self.received.is_empty() {
            self.answer(0);
        }
        let out = self.sides[x].s.revoke();
        self.sent(x, T_REVOKE, out);
    }

    /// `x` writes its state and reads it back. The state does not hold that
    /// `x` was ending, so it reads the Revoke again before anything else.
    fn restore(&mut self, x: usize) {
        let side = &mut self.sides[x];
        side.s = Session::from_bytes(&side.s.to_bytes().unwrap()).unwrap();
        self.steps.push(json!({"op": "restore", "side": NAME[x]}));
        if self.sides[x].ending {
            let k = self.sides[x].inbox.iter().position(|f| f.out.id == self.sides[x].revoke_id).unwrap();
            let got = self.read(x, k);
            assert!(got == "ending" || got == "revoked", "{got}");
        }
    }

    fn lose(&mut self, x: usize, k: usize) {
        let f = &mut self.sides[x].inbox[k];
        (f.tried, f.gone) = (true, true);
        let id = h(&f.out.id);
        self.steps.push(json!({"op": "lost", "side": NAME[x], "id": id}));
    }

    /// `x` reads its `k`th frame, which then leaves the mailbox, unless it is
    /// a Revoke that stays unread.
    fn read(&mut self, x: usize, k: usize) -> String {
        let f = self.sides[x].inbox[k].out.clone();
        let got = self.deliver(x, &f.id, &f.frame);
        let f = &mut self.sides[x].inbox[k];
        (f.tried, f.gone) = (got != "ending", got != "ending" && got != "Crypto");
        got
    }

    fn deliver(&mut self, x: usize, id: &[u8; 16], frame: &[u8]) -> String {
        let side = &mut self.sides[x];
        let r = side.s.receive(id, frame, &mut side.rng);
        let got = outcome(&r);
        let mut st = json!({"op": "deliver", "side": NAME[x], "id": h(id), "frame": h(frame), "outcome": got, "draws": side.rng.take()});
        match r {
            Ok(Event::PaymentRequest { request_id, .. }) => self.received.push((request_id, false)),
            Ok(Event::RequestWithdrawn { request_id, .. }) => {
                self.received.iter_mut().find(|(id, _)| *id == request_id).unwrap().1 = true;
            }
            Ok(Event::RevokeBehind) => (side.ending, side.revoke_id) = (true, *id),
            Ok(Event::Revoked) => side.ending = false,
            Ok(Event::Rekeyed { reply: Some(out), .. }) => {
                st["reply"] = json!({"id": h(&out.id), "frame": h(&out.frame)});
                self.sides[1 - x].inbox.push(Frame { out, tried: false, gone: false });
            }
            _ => {}
        }
        self.steps.push(st);
        got
    }

    /// `x` reads the current epoch's next `MAX_SKIP` + 1 ids and those of
    /// stored keys, again after a read in which a frame opened, then deletes
    /// the session (§5.4).
    fn end(&mut self, x: usize) {
        loop {
            let side = &self.sides[x];
            let ids = side.s.poll_lists(MAX_SKIP + 1);
            let there = |id: &[u8; 16]| side.inbox.iter().position(|f| f.out.id == *id && *id != side.revoke_id && !f.gone);
            let found: Vec<usize> = ids.current.iter().chain(&ids.stored).filter_map(there).collect();
            if found.is_empty() {
                break;
            }
            for k in found {
                self.read(x, k);
            }
        }
        self.sides[x].s.accept_revoke().unwrap();
        self.sides[x].ending = false;
        self.steps.push(json!({"op": "end", "side": NAME[x]}));
    }

    fn json(self) -> Value {
        json!({"root": h(&self.root), "caps": self.caps, "steps": self.steps})
    }
}

fn random_run(i: u32) -> Value {
    let seed = sha256(&[b"zeconnect session runs", &i.to_be_bytes()]);
    let mut dice = Dice(seed, 0);
    let mut run = Run::new(&seed, i % 2 == 1);
    let mut now = NOW;
    let mut revoked = false; // one Revoke in a run
    for step in 0..40 + dice.below(220) {
        let x = dice.below(2) as usize; // acting side
        if run.sides.iter().all(|side| side.s.is_revoked()) {
            break;
        }
        if x == WALLET && !run.confirmed {
            // the person confirms, or declines, before anything else
            if dice.below(20) == 0 {
                (run.confirmed, revoked) = (true, true);
                run.revoke(WALLET);
            } else {
                run.confirm();
            }
            continue;
        }
        if run.sides[x].ending && dice.below(4) == 0 {
            run.end(x);
            continue;
        }
        let sends = run.sides[x].sends();
        let roll = dice.below(100);
        if roll < 26 && sends {
            // a request (app), a result for a received request (wallet)
            if x == APP {
                run.request(dice.below(256) as u8, 1 + dice.below(1000));
            } else if !run.received.is_empty() {
                run.answer(dice.below(run.received.len() as u64) as usize);
            }
        } else if roll < 30 && sends {
            // a withdrawal of any request without a result here (app), the
            // pairing confirmed again once the first was read or lost (wallet)
            let open = run.sides[APP].s.pending_requests();
            if !run.lifecycle() {
                continue;
            } else if x == APP && !open.is_empty() {
                run.withdraw(open[dice.below(open.len() as u64) as usize]);
            } else if x == WALLET && run.sides[APP].inbox[0].gone && dice.below(3) == 0 {
                run.confirm();
            }
        } else if roll < 36 && sends {
            // a rekey offer: fresh, or the outstanding one again once due
            if dice.below(3) == 0 {
                now += REKEY_RESEND_SECS;
            }
            run.rekey(x, now);
        } else if roll < 37 && step > 20 && !revoked && sends {
            revoked = true;
            run.revoke(x);
        } else if roll < 40 && x == APP && sends {
            // a burst of requests while the wallet is away: up to twice the
            // window ahead of what it has read
            for _ in 0..30 + dice.below(110) {
                run.request(dice.below(256) as u8, 1);
            }
        } else if roll < 42 {
            run.restore(x);
        } else if !run.sides[x].inbox.is_empty() {
            // a delivery to x
            let ib = &run.sides[x].inbox;
            let waiting: Vec<usize> = (0..ib.len()).filter(|&k| !ib[k].tried).collect();
            let kind = dice.below(100);
            if kind < 80 && !waiting.is_empty() {
                // the oldest waiting frame, or another one; some are never delivered
                let k = if kind < 55 { waiting[0] } else { waiting[dice.below(waiting.len() as u64) as usize] };
                if dice.below(40) == 0 {
                    run.lose(x, k);
                } else {
                    run.read(x, k);
                }
                continue;
            }
            let k = dice.below(ib.len() as u64) as usize;
            let (mut id, mut frame) = (ib[k].out.id, ib[k].out.frame.clone());
            match kind % 3 {
                0 => {} // again
                1 => {
                    let at = dice.below(frame.len() as u64) as usize;
                    frame[at] ^= 1 << dice.below(8);
                }
                _ => id = ib[dice.below(ib.len() as u64) as usize].out.id,
            }
            run.deliver(x, &id, &frame);
        }
    }
    for x in [APP, WALLET] {
        if run.sides[x].ending {
            run.end(x);
        }
    }
    run.json()
}

/// `x` reads the newest frame sent to it.
fn last(run: &mut Run, x: usize) -> String {
    let k = run.sides[x].inbox.len() - 1;
    run.read(x, k)
}

/// Requests withdrawn while pending, once answered and before they arrive;
/// then a result in epoch 1 and a Revoke of epoch 0 the app reads first.
fn lifecycle_run() -> Value {
    let mut run = Run::new(&sha256(&[b"zeconnect session lifecycle run"]), true);
    let newest = |run: &Run| *run.sides[APP].s.pending_requests().last().unwrap();
    run.confirm();
    assert_eq!(last(&mut run, APP), "confirmed");
    run.confirm();
    assert_eq!(last(&mut run, APP), "ignored");
    // pending
    run.request(1, 1);
    assert_eq!(last(&mut run, WALLET), "request");
    run.withdraw(newest(&run));
    assert_eq!(last(&mut run, WALLET), "withdraw");
    run.answer(0);
    assert_eq!(last(&mut run, APP), "result");
    // answered, the result not read yet
    run.request(2, 2);
    assert_eq!(last(&mut run, WALLET), "request");
    run.answer(0);
    run.withdraw(newest(&run));
    assert_eq!((last(&mut run, WALLET), last(&mut run, APP)), ("ignored".into(), "result".into()));
    // overtaking its request, which is then refused
    run.request(3, 3);
    let late = run.sides[WALLET].inbox.len() - 1;
    run.withdraw(newest(&run));
    assert_eq!((last(&mut run, WALLET), run.read(WALLET, late)), ("ignored".into(), "Malformed".into()));
    // §5.4
    run.request(4, 4);
    assert_eq!(last(&mut run, WALLET), "request");
    run.rekey(APP, NOW);
    assert_eq!(last(&mut run, WALLET), "rekeyed 1 reply");
    let accept = run.sides[APP].inbox.len() - 1;
    run.revoke(WALLET); // answers the request first
    assert_eq!(run.read(APP, accept), "rekeyed 1 -");
    assert_eq!(last(&mut run, APP), "ending");
    let before = run.steps.len();
    run.end(APP);
    let read: Vec<&Value> = run.steps[before..].iter().map(|s| if s["op"] == "end" { &s["op"] } else { &s["outcome"] }).collect();
    assert_eq!(read, ["result", "end"]);
    run.json()
}

/// §5.4: `x` accepted its peer's rekey, the accept is lost, and the peer sends
/// the offer again and revokes. `x` reads the Revoke first: the offer behind it
/// draws no reply, and `x` sends nothing more, its own Revoke included.
fn ending_run(x: usize) -> Value {
    let peer = 1 - x;
    let mut run = Run::new(&sha256(&[b"zeconnect session ending run", NAME[x].as_bytes()]), true);
    run.confirm();
    assert_eq!(last(&mut run, APP), "confirmed");
    run.rekey(peer, NOW);
    assert_eq!(last(&mut run, x), "rekeyed 1 reply");
    let accept = run.sides[peer].inbox.len() - 1;
    run.lose(peer, accept);
    run.rekey(peer, NOW + REKEY_RESEND_SECS);
    let offer = run.sides[x].inbox.len() - 1;
    run.revoke(peer);
    assert_eq!(last(&mut run, x), "ending");
    // a send the core lets through is a step the reference refuses
    let before = run.steps.len();
    run.revoke(x);
    run.rekey(x, NOW);
    assert_eq!(run.steps.len(), before, "sent after the peer's Revoke");
    assert_eq!(run.read(x, offer), "ignored");
    run.revoke(x);
    run.end(x);
    run.json()
}

fn main() {
    let n: u32 = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(32);
    let runs: Vec<Value> = (0..n).map(random_run).chain([lifecycle_run(), ending_run(APP), ending_run(WALLET)]).collect();
    println!("{}", serde_json::to_string(&json!({"runs": runs})).unwrap());
}
