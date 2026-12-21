//! Writes random session runs as JSON for the session differential lane
//! (diff/session_ref.py): both sides of a paired session send, and frames
//! reach the other side in order, out of order, twice, altered, under
//! another frame's id, or never. Every frame sent and every outcome of
//! `Session::receive` is recorded, with each random draw a send or a
//! receive consumed.
//!
//! cargo run --example gen_session --features fuzzing -- <runs> > runs.json

use serde_json::{Value, json};
use zeconnect::crypto::{Entropy, sha256};
use zeconnect::handshake::{AppPairing, WalletPairing};
use zeconnect::messages::{AppHello, CAP_NU63, Network, PaymentResult, ResultStatus, WalletHello};
use zeconnect::payment::PaymentSpec;
use zeconnect::session::{Event, REKEY_RESEND_SECS, Session};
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
        Ok(Event::Rekeyed { epoch, reply }) => format!("rekeyed {epoch} {}", if reply.is_some() { "reply" } else { "-" }),
        Ok(Event::Ignored) => "ignored".into(),
        Ok(Event::Revoked) => "revoked".into(),
        Ok(_) => "other".into(),
        Err(e) => format!("{e:?}").split('(').next().unwrap().to_string(),
    }
}

struct Side {
    s: Session,
    rng: Rec,
    /// Frames the other side sent toward this one: (id, frame, delivered).
    inbox: Vec<(Outgoing, bool)>,
}

fn run(i: u32) -> Value {
    let seed = sha256(&[b"zeconnect session runs", &i.to_be_bytes()]);
    let mut dice = Dice(seed, 0);
    let now0 = 1_800_000_000u64;
    let route = zeconnect::offer::Route {
        relay: "https://relay.example".into(),
        ohttp_relay: "https://ohttp.example".into(),
        keys_hash: [9; 32],
    };
    let ah = AppHello { app_name: "Example App".into(), max_zat: 21_000_000 * 100_000_000, return_link: None };
    let wh = WalletHello { wallet_name: "Example Wallet".into(), network: Network::Test, caps: CAP_NU63, max_payments: 0 };
    let mut ra = Rec { seed: sha256(&[&seed, b"app"]), ctr: 0, draws: vec![] };
    let mut rw = Rec { seed: sha256(&[&seed, b"wallet"]), ctr: 0, draws: vec![] };
    let (mut ap, m0) = AppPairing::new(&route, ah, now0, 120, &mut ra).unwrap();
    let mut wp = WalletPairing::from_offer_text(&ap.offer_text().unwrap(), now0, wh).unwrap();
    let m1 = wp.on_msg0(&m0.frame, now0, &mut rw).unwrap();
    let (pa, m2) = ap.on_msg1(&m1.frame, now0, &mut ra).unwrap();
    let pw = wp.on_msg2(&m2.frame, now0).unwrap();
    let root = pa.session.root_for_diff();
    assert_eq!(root, pw.session.root_for_diff());
    ra.take();
    rw.take();
    let mut sides = [
        Side { s: pa.session, rng: ra, inbox: vec![] },
        Side { s: pw.session, rng: rw, inbox: vec![] },
    ];
    let name = ["app", "wallet"];
    let mut now = now0;
    let mut steps: Vec<Value> = Vec::new();
    let mut received: Vec<[u8; 16]> = Vec::new(); // wallet: requests without a result sent
    let mut revoke_at = 0usize;
    let n_steps = 40 + dice.below(220) as usize;
    for step in 0..n_steps {
        let x = dice.below(2) as usize; // acting side
        let y = 1 - x;
        if sides[0].s.is_revoked() && sides[1].s.is_revoked() {
            break;
        }
        let roll = dice.below(100);
        let send = |sides: &mut [Side; 2], steps: &mut Vec<Value>, ty: u8, out: Result<Outgoing, Error>, draws| {
            let Ok(out) = out else { return };
            steps.push(json!({"op": "send", "side": name[x], "type": ty, "id": h(&out.id), "frame": h(&out.frame), "draws": draws}));
            sides[y].inbox.push((out, false));
        };
        if roll < 30 && !sides[x].s.is_revoked() {
            // send: a request (app), a result for a received request (wallet)
            if x == 0 {
                let addr = orchard(dice.below(256) as u8);
                let spec = PaymentSpec { address: addr, amount_zat: 1 + dice.below(1000), label: None };
                let r = sides[0].s.request_payment(&[spec], &mut sides[0].rng).map(|(_, o)| o);
                let d = sides[0].rng.take();
                send(&mut sides, &mut steps, 0x10, r, d);
            } else if let Some(rid) = (!received.is_empty()).then(|| received.remove(dice.below(received.len() as u64) as usize)) {
                let res = PaymentResult { request_id: rid, status: ResultStatus::Declined, txid: [0; 32], reason: String::new() };
                let r = sides[1].s.send_result(&res);
                send(&mut sides, &mut steps, 0x11, r, vec![]);
            }
        } else if roll < 36 && !sides[x].s.is_revoked() {
            // a rekey offer: fresh, or the outstanding one again once due
            if dice.below(3) == 0 {
                now += REKEY_RESEND_SECS;
            }
            let r = sides[x].s.start_rekey(now, &mut sides[x].rng);
            let d = sides[x].rng.take();
            send(&mut sides, &mut steps, 0x30, r, d);
        } else if roll < 37 && step > 20 && revoke_at == 0 && !sides[x].s.is_revoked() {
            revoke_at = step;
            let r = sides[x].s.revoke();
            send(&mut sides, &mut steps, 0x20, r, vec![]);
        } else if roll < 40 && x == 0 && !sides[0].s.is_revoked() {
            // a burst of requests while the wallet is away: up to twice the
            // window ahead of what it has read
            for _ in 0..30 + dice.below(110) {
                let addr = orchard(dice.below(256) as u8);
                let spec = PaymentSpec { address: addr, amount_zat: 1, label: None };
                let r = sides[0].s.request_payment(&[spec], &mut sides[0].rng).map(|(_, o)| o);
                let d = sides[0].rng.take();
                send(&mut sides, &mut steps, 0x10, r, d);
            }
        } else if roll < 42 {
            // the state written and read back
            let b = sides[x].s.to_bytes().unwrap();
            sides[x].s = Session::from_bytes(&b).unwrap();
            steps.push(json!({"op": "restore", "side": name[x]}));
        } else if !sides[x].inbox.is_empty() {
            // a delivery to x
            let ib = &sides[x].inbox;
            let waiting: Vec<usize> = (0..ib.len()).filter(|&k| !ib[k].1).collect();
            let kind = dice.below(100);
            let (id, frame, k) = if kind < 80 && !waiting.is_empty() {
                // the oldest waiting frame, or another one; some are never delivered
                let k = if kind < 55 { waiting[0] } else { waiting[dice.below(waiting.len() as u64) as usize] };
                if dice.below(40) == 0 {
                    sides[x].inbox[k].1 = true; // lost at the directory
                    steps.push(json!({"op": "lost", "side": name[x], "id": h(&sides[x].inbox[k].0.id)}));
                    continue;
                }
                (ib[k].0.id, ib[k].0.frame.clone(), Some(k))
            } else {
                let k = dice.below(ib.len() as u64) as usize;
                let (mut id, mut frame) = (ib[k].0.id, ib[k].0.frame.clone());
                match kind % 3 {
                    0 => {} // again
                    1 => {
                        let at = dice.below(frame.len() as u64) as usize;
                        frame[at] ^= 1 << dice.below(8);
                    }
                    _ => id = ib[dice.below(ib.len() as u64) as usize].0.id,
                }
                (id, frame, None)
            };
            let r = sides[x].s.receive(&id, &frame, &mut sides[x].rng);
            let draws = sides[x].rng.take();
            let mut st = json!({"op": "deliver", "side": name[x], "id": h(&id), "frame": h(&frame), "outcome": outcome(&r), "draws": draws});
            if let Some(k) = k {
                sides[x].inbox[k].1 = true;
            }
            match r {
                Ok(Event::PaymentRequest { request_id, .. }) => received.push(request_id),
                Ok(Event::Rekeyed { reply: Some(out), .. }) => {
                    st["reply"] = json!({"id": h(&out.id), "frame": h(&out.frame)});
                    sides[y].inbox.push((out, false));
                }
                _ => {}
            }
            steps.push(st);
        }
    }
    json!({"root": h(&root), "steps": steps})
}

fn main() {
    let n: u32 = std::env::args().nth(1).map(|s| s.parse().unwrap()).unwrap_or(32);
    let runs: Vec<Value> = (0..n).map(run).collect();
    let requests = runs
        .iter()
        .flat_map(|r| r["steps"].as_array().unwrap().iter())
        .filter(|s| s["op"] == "send" && s["type"] == 0x10)
        .count();
    assert!(n == 0 || requests > 0, "the runs send payment requests");
    println!("{}", serde_json::to_string(&json!({"runs": runs})).unwrap());
}
