//! Access modules (docs/ACCESS.md): body codecs and their refusals, the
//! session address rule over every UA revision vector, sign-in key
//! derivation, signing, part split and reassembly, and the canPay limit.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::Error;
use zeconnect::access::*;
use zeconnect::messages::{MAX_BODY, Network};

const SEED: [u8; 32] = [7; 32];
const ORIGIN: &str = "https://explorer.example";

fn request(algs: &[u16]) -> SignInRequest {
    SignInRequest {
        query_id: [1; 16],
        origin: ORIGIN.into(),
        nonce: [2; 32],
        issued_at: 1_000_000,
        expires: 1_000_600,
        algs: algs.to_vec(),
    }
}

fn signed(req: &SignInRequest) -> SignInOutcome {
    sign_in(&SEED, 0, req, req.issued_at, [9; 32]).unwrap()
}

/// Feeds `parts` to one assembly in order; the first refusal, or the outcome.
fn assemble(req: &SignInRequest, parts: Vec<SignInPart>) -> Result<Option<SignInOutcome>, Error> {
    let mut asm = SignInAssembly::default();
    let mut res = Ok(None);
    for p in parts {
        res = Ok(asm.add(req, p)?);
    }
    res
}

#[test]
fn unknown_module_bits_are_carried() {
    let req = AccessRequest { request_id: [3; 16], modules: Modules::from_bits(1 << 31 | 1) };
    assert_eq!(AccessRequest::decode(&req.encode()).unwrap(), req);
}

#[test]
fn grant_rules() {
    let ok = AccessGrant { request_id: [3; 16], supported: Modules::KNOWN, granted: Modules::ADDRESS, since: 0 };
    assert_eq!(AccessGrant::decode(&ok.encode().unwrap()).unwrap(), ok);
    let unsupported = Err(Error::Access("a granted module is not supported"));
    let since = Err(Error::Access("since is set exactly when fullHistory is granted"));
    assert_eq!(AccessGrant { supported: Modules::ADDRESS, granted: Modules::SIGN_IN, ..ok }.encode(), unsupported);
    // the same from a peer: granted carries bit 31, which supported lacks
    let mut b = ok.encode().unwrap();
    b[20..24].copy_from_slice(&(1u32 << 31 | 1).to_be_bytes());
    assert_eq!(AccessGrant::decode(&b).err(), unsupported.err());
    let full = AccessGrant { request_id: [0; 16], supported: Modules::KNOWN, granted: Modules::FULL_HISTORY, since: 5 };
    assert!(full.encode().is_ok());
    assert_eq!(AccessGrant { since: 0, ..full }.encode(), since);
    assert_eq!(AccessGrant { granted: Modules::APP_HISTORY, ..full }.encode(), since);
}

/// ACCESS §4 over every address of ua-revisions.json: accepted exactly when
/// the address is shielded and has no transparent receiver.
#[test]
fn session_address_over_the_ua_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/ua-revisions.json")).unwrap();
    let mut transparent_refused = 0;
    for a in v["addresses"].as_array().unwrap() {
        let addr = a["address"].as_str().unwrap();
        let name = a["name"].as_str().unwrap();
        let network = match a["network"].as_u64().unwrap() {
            0 => Network::Main,
            1 => Network::Test,
            _ => Network::Regtest,
        };
        let shielded = matches!(a["outcome"].as_str().unwrap(), "orchard" | "sapling");
        let transparent = name.contains("p2pkh") || name.contains("p2sh");
        assert_eq!(check_session_address(addr, network).is_ok(), shielded && !transparent, "{name}");
        if shielded && transparent {
            transparent_refused += 1;
        }
    }
    assert!(transparent_refused > 0, "the vectors reach the transparent rule");
}

#[test]
fn every_algorithm_signs_splits_and_reassembles_out_of_order() {
    for alg in SignInAlg::ALL {
        let req = request(&[alg.id()]);
        let outcome = signed(&req);
        let parts = sign_in_parts(req.query_id, &outcome);
        assert_eq!(parts.len(), (alg.public_key_len() + alg.signature_len()).div_ceil(SIGN_IN_PART_MAX));
        for p in &parts {
            assert!(p.encode().unwrap().len() <= MAX_BODY);
        }
        let reversed = parts.into_iter().rev().map(|p| SignInPart::decode(&p.encode().unwrap()).unwrap()).collect();
        assert_eq!(assemble(&req, reversed).unwrap(), Some(outcome));
    }
}

#[test]
fn keys_are_separate_per_origin_algorithm_and_account() {
    let key = |seed: &[u8], account, alg, origin| sign_in_seed(seed, account, alg, origin);
    let a = key(&SEED, 0, SignInAlg::MlDsa44, ORIGIN).unwrap();
    assert_eq!(*a, *key(&SEED, 0, SignInAlg::MlDsa44, ORIGIN).unwrap());
    assert_ne!(*a, *key(&SEED, 0, SignInAlg::MlDsa44, "https://other.example").unwrap());
    assert_ne!(*a, *key(&SEED, 0, SignInAlg::MlDsa44, "https://explorer.example:443").unwrap());
    assert_ne!(*a, *key(&SEED, 0, SignInAlg::MlDsa65, ORIGIN).unwrap());
    assert_ne!(*a, *key(&SEED, 1, SignInAlg::MlDsa44, ORIGIN).unwrap());
    assert_eq!(key(&SEED, 1 << 31, SignInAlg::MlDsa44, ORIGIN).err(), Some(Error::Access("account")));
    assert!(key(&SEED, (1 << 31) - 1, SignInAlg::MlDsa44, ORIGIN).is_ok());
    assert_eq!(key(&[7; 31], 0, SignInAlg::MlDsa44, ORIGIN).err(), Some(Error::Access("seed")));
    // hedged: two signatures of one statement differ, under one key
    let req = request(&[1]);
    let a = sign_in(&SEED, 0, &req, req.issued_at, [1; 32]).unwrap();
    let b = sign_in(&SEED, 0, &req, req.issued_at, [2; 32]).unwrap();
    assert_ne!(a, b);
    let (SignInOutcome::Signed { public_key: pa, .. }, SignInOutcome::Signed { public_key: pb, .. }) = (&a, &b) else {
        panic!("not signed")
    };
    assert_eq!(pa, pb);
}

#[test]
fn sign_in_request_refusals() {
    let ok = request(&[1]);
    assert_eq!(SignInRequest::decode(&ok.encode().unwrap()).unwrap(), ok);
    let origin = Err(Error::Access("origin"));
    let validity = Err(Error::Access("validity"));
    let count = Err(Error::Access("algorithm count"));
    let ids = Err(Error::Access("algorithm ids are nonzero and distinct"));
    let with_origin = |o: &str| SignInRequest { origin: o.into(), ..ok.clone() }.encode();
    assert_eq!(with_origin("https://a.example/path"), origin);
    assert_eq!(with_origin("https://a.example/"), origin);
    assert_eq!(with_origin("https://user@a.example"), origin);
    assert_eq!(with_origin("ftp://a.example"), origin);
    // CONNECT §2's URL rule: http only in a dev-relay build (offer.rs)
    if cfg!(feature = "dev-relay") {
        assert!(with_origin("http://a.example").is_ok());
    } else {
        assert_eq!(with_origin("http://a.example"), origin);
    }
    assert!(with_origin("https://a.example:8443").is_ok());
    let with_expiry = |e| SignInRequest { expires: e, ..ok.clone() }.encode();
    assert_eq!(with_expiry(ok.issued_at), validity);
    assert_eq!(with_expiry(ok.issued_at - 1), validity);
    assert_eq!(with_expiry(ok.issued_at + SIGN_IN_MAX_VALIDITY + 1), validity);
    assert!(with_expiry(ok.issued_at + SIGN_IN_MAX_VALIDITY).is_ok());
    let with_algs = |a: Vec<u16>| SignInRequest { algs: a, ..ok.clone() }.encode();
    assert_eq!(with_algs(vec![]), count);
    assert_eq!(with_algs((1..=9).collect()), count);
    assert_eq!(with_algs(vec![2, 1, 2]), ids);
    assert_eq!(with_algs(vec![0]), ids);
    assert!(with_algs((1..=8).collect()).is_ok());
    // nine ids from a peer
    let mut b = ok.encode().unwrap();
    b.truncate(b.len() - 4);
    b.extend_from_slice(&9u16.to_be_bytes());
    for i in 1..=9u16 {
        b.extend_from_slice(&i.to_be_bytes());
    }
    assert_eq!(SignInRequest::decode(&b).err(), count.err());
    assert_eq!(sign_in(&SEED, 0, &ok, ok.expires + 1, [0; 32]), Err(Error::Expired));
    assert!(sign_in(&SEED, 0, &ok, ok.expires, [0; 32]).is_ok());
}

#[test]
fn a_signature_for_another_request_is_refused() {
    let req = request(&[1]);
    let parts = sign_in_parts(req.query_id, &signed(&req));
    let bad = Err(Error::Access("sign-in signature"));
    assert_eq!(assemble(&SignInRequest { nonce: [3; 32], ..req.clone() }, parts.clone()), bad);
    assert_eq!(assemble(&SignInRequest { origin: "https://evil.example".into(), ..req.clone() }, parts.clone()), bad);
    assert_eq!(assemble(&SignInRequest { expires: req.expires - 1, ..req.clone() }, parts.clone()), bad);
    assert_eq!(assemble(&request(&[2]), parts.clone()), Err(Error::Access("algorithm not accepted")));
    let mut flipped = parts.clone();
    let last = flipped.last_mut().unwrap();
    *last.bytes.last_mut().unwrap() ^= 1;
    assert_eq!(assemble(&req, flipped), bad);
    // a key and signature valid for another origin
    let other = SignInRequest { origin: "https://evil.example".into(), ..req.clone() };
    assert_eq!(assemble(&req, sign_in_parts(req.query_id, &signed(&other))), bad);
    assert!(assemble(&req, parts).unwrap().is_some());
}

#[test]
fn part_rules() {
    let req = request(&[3]);
    let parts = sign_in_parts(req.query_id, &signed(&req));
    assert_eq!(parts.len(), 2);
    let mut asm = SignInAssembly::default();
    assert_eq!(asm.add(&req, parts[0].clone()), Ok(None));
    assert_eq!(asm.add(&req, parts[0].clone()), Err(Error::Access("sign-in part repeated")));
    let disagree = Err(Error::Access("sign-in parts disagree"));
    assert_eq!(asm.add(&req, SignInPart { parts: 3, ..parts[1].clone() }), disagree);
    assert_eq!(asm.add(&req, SignInPart { alg: 2, ..parts[1].clone() }), disagree);
    let mut short = parts[1].clone();
    short.bytes.pop();
    assert_eq!(asm.add(&req, short), Err(Error::Access("sign-in length")));
    let part = Err(Error::Access("sign-in part"));
    assert_eq!(SignInPart { part: 2, ..parts[0].clone() }.encode(), part);
    assert_eq!(SignInPart { parts: 0, ..parts[0].clone() }.encode(), part);
    assert_eq!(SignInPart { bytes: vec![0; SIGN_IN_PART_MAX + 1], ..parts[0].clone() }.encode(), part);
    let mut b = parts[0].encode().unwrap();
    b.push(0);
    assert_eq!(SignInPart::decode(&b), Err(Error::Malformed("trailing bytes")));
    let status = Err(Error::Access("sign-in part status"));
    for (outcome, st) in [(SignInOutcome::Declined, 1), (SignInOutcome::NoAcceptedAlgorithm, 2)] {
        let ps = sign_in_parts([1; 16], &outcome);
        assert_eq!(ps.len(), 1);
        let p = SignInPart::decode(&ps[0].encode().unwrap()).unwrap();
        assert_eq!(assemble(&request(&[1]), vec![p.clone()]), Ok(Some(outcome)));
        assert_eq!(SignInPart { status: st, alg: 1, ..p.clone() }.encode(), status);
        assert_eq!(SignInPart { bytes: vec![1], ..p.clone() }.encode(), status);
        assert_eq!(SignInPart { parts: 2, ..p }.encode(), status);
    }
}

fn entry(n: u8, time: u64) -> HistoryEntry {
    HistoryEntry { txid: [n; 32], state: HistoryState::Mined, height: 10, time, in_zat: 1, out_zat: 0 }
}

#[test]
fn history_rules() {
    let entries = (1..=60u8).map(|n| entry(n, 1000 - u64::from(n))).collect();
    let full = HistoryAnswer { query_id: [1; 16], read: true, since: 0, next: 9, entries };
    let b = full.encode().unwrap();
    assert_eq!(b.len(), 16 + 1 + 8 + 8 + 2 + 60 * 61);
    assert!(b.len() <= MAX_BODY);
    assert_eq!(HistoryAnswer::decode(&b).unwrap(), full);
    let mut over = full.clone();
    over.entries.push(entry(200, 1));
    assert_eq!(over.encode(), Err(Error::Access("history page")));
    let ok = HistoryAnswer { query_id: [1; 16], read: true, since: 100, next: 0, entries: vec![entry(1, 300), entry(2, 300), entry(3, 100)] };
    assert!(ok.encode().is_ok(), "equal times, and an entry at since itself");
    let edit = |f: &dyn Fn(&mut HistoryAnswer)| {
        let mut a = ok.clone();
        f(&mut a);
        a.encode().err()
    };
    let txids = Some(Error::Access("history txids are nonzero and distinct"));
    let height = Some(Error::Access("height is set exactly when mined"));
    let order = Some(Error::Access("history entries are newest first, from since on"));
    assert_eq!(edit(&|a| a.entries[1].txid = a.entries[0].txid), txids);
    assert_eq!(edit(&|a| a.entries[0].txid = [0; 32]), txids);
    assert_eq!(edit(&|a| a.entries[0].state = HistoryState::Waiting), height);
    assert_eq!(edit(&|a| a.entries[0].height = 0), height);
    assert_eq!(edit(&|a| a.entries.reverse()), order);
    assert_eq!(edit(&|a| a.entries[2].time = 99), order);
    assert_eq!(edit(&|a| a.entries[0].out_zat = 21_000_000 * 100_000_000 + 1), Some(Error::Amount("history amount")));
    assert_eq!(
        edit(&|a| {
            a.entries[0].state = HistoryState::Expired;
            a.entries[0].height = 0;
        }),
        None
    );
    let unread = Err(Error::Access("unread history has no entries"));
    assert!(HistoryAnswer { read: false, entries: vec![], next: 0, ..ok.clone() }.encode().is_ok());
    assert_eq!(HistoryAnswer { read: false, ..ok.clone() }.encode(), unread);
    assert_eq!(HistoryAnswer { read: false, entries: vec![], next: 4, ..ok.clone() }.encode(), unread);
    let mut b = ok.encode().unwrap();
    b[16] = 2;
    assert_eq!(HistoryAnswer::decode(&b), Err(Error::Access("history status")));
    let mut b = ok.encode().unwrap();
    b[16 + 1 + 8 + 8 + 2 + 32] = 3;
    assert_eq!(HistoryAnswer::decode(&b), Err(Error::Access("history state")));
}

#[test]
fn can_pay_rules() {
    let q = CanPayQuery { query_id: [1; 16], zat: 500 };
    let amount = Err(Error::Amount("canPay amount"));
    assert!(q.encode(500).is_ok());
    assert_eq!(q.encode(499), amount);
    assert_eq!(CanPayQuery { zat: 0, ..q }.encode(500), amount);
    assert_eq!(CanPayQuery::decode(&q.encode(500).unwrap(), 499).err(), amount.err());
    let mut b = CanPayAnswer { query_id: [1; 16], answer: CanPay::Limited }.encode();
    assert_eq!(CanPayAnswer::decode(&b).unwrap().answer, CanPay::Limited);
    b[16] = 4;
    assert_eq!(CanPayAnswer::decode(&b), Err(Error::Access("canPay answer")));
    // four values a window; a repeat costs nothing; the window's edge
    let t = 1_000_000;
    let mut l = CanPayLedger::default();
    for z in 1..=4 {
        assert!(l.admit(z, t));
    }
    assert!(!l.admit(5, t + 10));
    assert!(l.admit(2, t + 10));
    assert!(!l.admit(5, t + CAN_PAY_WINDOW - 1));
    assert!(l.admit(5, t + CAN_PAY_WINDOW));
    // a clock stepped back keeps the entries in force
    let mut l = CanPayLedger::default();
    for z in 1..=4 {
        assert!(l.admit(z, t));
    }
    assert!(!l.admit(5, t - 5000));
    assert!(!l.admit(5, 0));
}

#[test]
fn address_answer_rules() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/ua-revisions.json")).unwrap();
    let addresses = v["addresses"].as_array().unwrap();
    let orchard = addresses.iter().find(|a| a["name"] == "r2 orchard" && a["network"] == 0).unwrap();
    let a = AddressAnswer { query_id: [1; 16], address: orchard["address"].as_str().unwrap().into() };
    let b = a.encode(Network::Main).unwrap();
    assert_eq!(AddressAnswer::decode(&b, Network::Main).unwrap(), a);
    assert_eq!(AddressAnswer::decode(&b, Network::Test), Err(Error::WrongNetwork));
    assert_eq!(AddressAnswer { address: String::new(), ..a }.encode(Network::Main), Err(Error::NotShielded));
}

#[test]
fn module_set_operations() {
    let ab = Modules::from_bits(0b0011);
    let bc = Modules::from_bits(0b0110);
    assert_eq!(ab.intersection(bc), Modules::from_bits(0b0010));
    assert_eq!(ab.difference(bc), Modules::from_bits(0b0001));
    assert_eq!(bc.difference(ab), Modules::from_bits(0b0100));
    assert_eq!(ab.difference(Modules::NONE), ab);
    assert_eq!(ab.intersection(Modules::NONE), Modules::NONE);
    assert_eq!(Modules::HISTORY.bits(), 0b1_0100);
}

#[test]
fn time_bounds_are_24_hours() {
    // ACCESS §5.3 and §8: 24 hours, in seconds
    assert_eq!(SIGN_IN_MAX_VALIDITY, 86_400);
    assert_eq!(CAN_PAY_WINDOW, 86_400);
    let ok = request(&[1]);
    assert!(SignInRequest { expires: ok.issued_at + 86_400, ..ok.clone() }.encode().is_ok());
    assert_eq!(SignInRequest { expires: ok.issued_at + 86_401, ..ok }.encode(), Err(Error::Access("validity")));
    let t = 1_000_000;
    let mut l = CanPayLedger::default();
    for z in 1..=4 {
        assert!(l.admit(z, t));
    }
    assert!(!l.admit(5, t + 86_399));
    assert!(l.admit(5, t + 86_400));
}

#[test]
fn sign_in_request_algorithm_count_from_a_peer() {
    let ok = request(&[1]);
    let count = Err(Error::Access("algorithm count"));
    // eight ids decode
    let eight = SignInRequest { algs: (1..=8).collect(), ..ok.clone() };
    assert_eq!(SignInRequest::decode(&eight.encode().unwrap()).unwrap(), eight);
    // a count over eight is refused before any id is read
    for n in [9u16, 0xffff] {
        let mut b = ok.encode().unwrap();
        b.truncate(b.len() - 4);
        b.extend_from_slice(&n.to_be_bytes());
        assert_eq!(SignInRequest::decode(&b), count, "{n}");
    }
}

#[test]
fn a_signed_part_names_an_algorithm_and_carries_bytes() {
    let req = request(&[1]);
    let p = sign_in_parts(req.query_id, &signed(&req)).remove(0);
    let status = Err(Error::Access("sign-in part status"));
    assert_eq!(p.status, 0);
    assert!(p.encode().is_ok());
    assert_eq!(SignInPart { alg: 0, ..p.clone() }.encode(), status);
    assert_eq!(SignInPart { bytes: vec![], ..p.clone() }.encode(), status);
    assert_eq!(SignInPart { alg: 0, bytes: vec![], ..p.clone() }.encode(), status);
    let mut b = p.encode().unwrap();
    b[17..19].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(SignInPart::decode(&b).err(), status.err());
}

#[test]
fn history_amounts_up_to_max_money_and_every_state_decode() {
    const MAX: u64 = 21_000_000 * 100_000_000;
    let at = |in_zat, out_zat| HistoryAnswer {
        query_id: [1; 16],
        read: true,
        since: 0,
        next: 0,
        entries: vec![HistoryEntry { in_zat, out_zat, ..entry(1, 10) }],
    };
    let amount = Err(Error::Amount("history amount"));
    for a in [at(MAX, 0), at(0, MAX), at(MAX, MAX)] {
        assert_eq!(HistoryAnswer::decode(&a.encode().unwrap()).unwrap(), a);
    }
    assert_eq!(at(MAX + 1, 0).encode(), amount);
    assert_eq!(at(0, MAX + 1).encode(), amount);
    assert_eq!(at(MAX + 2, 0).encode(), amount);
    // every state, and an unread answer, decode as sent
    let states = HistoryAnswer {
        query_id: [1; 16],
        read: true,
        since: 0,
        next: 7,
        entries: vec![
            entry(1, 30),
            HistoryEntry { state: HistoryState::Waiting, height: 0, ..entry(2, 20) },
            HistoryEntry { state: HistoryState::Expired, height: 0, ..entry(3, 10) },
        ],
    };
    assert_eq!(HistoryAnswer::decode(&states.encode().unwrap()).unwrap(), states);
    let unread = HistoryAnswer { read: false, next: 0, entries: vec![], ..states };
    assert_eq!(HistoryAnswer::decode(&unread.encode().unwrap()).unwrap(), unread);
}

#[test]
fn every_can_pay_answer_decodes() {
    for answer in [CanPay::Yes, CanPay::No, CanPay::Unread, CanPay::Limited] {
        let a = CanPayAnswer { query_id: [1; 16], answer };
        assert_eq!(CanPayAnswer::decode(&a.encode()).unwrap(), a);
    }
}
