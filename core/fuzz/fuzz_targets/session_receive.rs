//! A session driven by a script of fuzzed steps (§5, §6): frames of any
//! type and body sealed by the peer, raw frames at polled ids, held and
//! late frames, rekeys and restores. Every message decoder behind
//! `Session::receive` runs on the bodies: PaymentRequest (check_request),
//! PaymentResult, Request/TxStatus Query and Answer, RekeyOffer,
//! RekeyAccept and Revoke.
//!
//! Checked: no panic; a frame refused as Crypto changes nothing; saved
//! bytes restore to the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::Error;
use zeconnect::session::Session;
use zeconnect_fuzz::{Input, NOW, Seeded, pair};

fn restore(s: &Session) -> Session {
    let b = s.to_bytes().unwrap();
    let r = Session::from_bytes(&b).unwrap();
    assert_eq!(r.to_bytes().unwrap(), b, "restore is exact");
    r
}

fn deliver(to: &mut Session, id: &[u8; 16], frame: &[u8], rng: &mut Seeded) {
    let before = to.to_bytes().unwrap();
    match to.receive(id, frame, rng) {
        Err(Error::Crypto) => assert_eq!(to.to_bytes().unwrap(), before, "a frame that fails to open changes nothing"),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let (pa, pw) = pair(4);
    let (mut s, mut rng) = ([pa.session, pw.session], Seeded([9; 32], 0));
    let mut held: Vec<(usize, zeconnect::Outgoing)> = Vec::new();
    let mut inp = Input(data);
    let mut now = NOW;
    for _ in 0..32 {
        let Some(op) = inp.u8() else { break };
        let from = (op >> 7) as usize; // 0 app, 1 wallet
        let to = 1 - from;
        match op & 7 {
            0 | 1 => {
                let (Some(ty), Some(n)) = (inp.u8(), inp.u16()) else { break };
                let body = inp.take(n as usize % 4096).to_vec();
                if let Ok(out) = s[from].fuzz_seal(ty, &body) {
                    if op & 7 == 0 {
                        let (a, b) = s.split_at_mut(1);
                        let peer = if to == 0 { &mut a[0] } else { &mut b[0] };
                        deliver(peer, &out.id, &out.frame, &mut rng);
                    } else {
                        held.push((to, out));
                    }
                }
            }
            2 => {
                if let Some(k) = inp.u8() {
                    if !held.is_empty() {
                        let (t, out) = held.remove(k as usize % held.len());
                        deliver(&mut s[t], &out.id, &out.frame, &mut rng);
                    }
                }
            }
            3 => s[from] = restore(&s[from]),
            4 => {
                now += u64::from(inp.u8().unwrap_or(0)) * 86_400;
                if let Ok(out) = s[from].start_rekey(now, &mut rng) {
                    held.push((to, out));
                }
            }
            5 => {
                // raw bytes at an id the receiver polls
                let ids = s[to].poll_ids(4);
                let (Some(k), Some(n)) = (inp.u8(), inp.u16()) else { break };
                let frame = inp.take(n as usize % 4200).to_vec();
                if !ids.is_empty() {
                    let id = ids[k as usize % ids.len()];
                    deliver(&mut s[to], &id, &frame, &mut rng);
                }
            }
            6 => {
                let _ = s[from].rekey_due(now);
                let _ = s[from].poll_ids(u64::from(inp.u8().unwrap_or(0)));
            }
            _ => {
                if let Ok(out) = s[from].revoke() {
                    held.push((to, out));
                }
            }
        }
    }
    for x in &s {
        restore(x);
    }
});
