//! Writes access module vectors as JSON (docs/ACCESS.md) for the differential
//! lane (diff/access_ref.py):
//!
//! - `bodies`: one body of each type 0x40..=0x47 per case, with its fields;
//! - `mutations`: each body with one byte changed, cut or added, and the
//!   core's verdict on it (`ok` or the error);
//! - `addresses`: generated Unified Addresses, addresses of the other kinds,
//!   and the forms of an address that are not its encoding, with the core's
//!   §4 verdict on each network;
//! - `sign_in`: seed, account, request and randomness, with the derived ξ,
//!   public key, signature and the parts sent (§5).
//!
//! cargo run --example gen_access_vectors -- <count> > access.json
use serde_json::{Value, json};
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zeconnect::access::*;
use zeconnect::crypto::sha256;
use zeconnect::messages::Network;

/// SHA-256(label || case || counter) stream.
struct Draw {
    label: [u8; 32],
    ctr: u64,
}

impl Draw {
    fn new(what: &str, i: u32) -> Self {
        Draw { label: sha256(&[b"zeconnect access vectors", what.as_bytes(), &i.to_be_bytes()]), ctr: 0 }
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for chunk in out.chunks_mut(32) {
            let b = sha256(&[&self.label, &self.ctr.to_be_bytes()]);
            self.ctr += 1;
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        out
    }
    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.bytes())
    }
    fn below(&mut self, n: u64) -> u64 {
        self.u64() % n
    }
    fn vec(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.bytes::<1>()[0]).collect()
    }
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn verdict<T>(r: Result<T, zeconnect::Error>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => format!("{e:?}"),
    }
}

const ORIGINS: [&str; 6] = [
    "https://shop.example",
    "https://explorer.example.org",
    "https://a.example:8443",
    "https://[::1]:9",
    "https://xn--bcher-kva.example",
    "https://very-long-subdomain-name.of.an.example.com:65535",
];

fn history_answer(d: &mut Draw) -> HistoryAnswer {
    let read = d.below(5) != 0;
    let since = if d.below(2) == 0 { 0 } else { 1_700_000_000 + d.below(1_000_000) };
    let n = if read { d.below(HISTORY_PAGE_MAX as u64 + 1) as usize } else { 0 };
    let mut time = since + 10_000_000;
    let mut entries = Vec::with_capacity(n);
    for k in 0..n {
        time -= d.below(3) * d.below(10_000); // equal times occur
        let mut txid: [u8; 32] = d.bytes();
        txid[0] = k as u8 + 1; // distinct, nonzero
        let state = [HistoryState::Mined, HistoryState::Waiting, HistoryState::Expired][d.below(3) as usize];
        let height = if state == HistoryState::Mined { 1 + d.below(4_000_000) as u32 } else { 0 };
        let amount = |d: &mut Draw| if d.below(3) == 0 { 0 } else { d.below(21_000_000 * 100_000_000 + 1) };
        let (in_zat, out_zat) = (amount(d), amount(d));
        entries.push(HistoryEntry { txid, state, height, time: time.max(since), in_zat, out_zat });
    }
    let next = if read && d.below(2) == 0 { d.u64() } else { 0 };
    HistoryAnswer { query_id: d.bytes(), read, since, next, entries }
}

fn history_json(a: &HistoryAnswer) -> Value {
    let entries: Vec<Value> = a
        .entries
        .iter()
        .map(|e| {
            json!({"txid": h(&e.txid), "state": e.state as u8, "height": e.height, "time": e.time,
                   "in_zat": e.in_zat, "out_zat": e.out_zat})
        })
        .collect();
    json!({"query_id": h(&a.query_id), "read": a.read, "since": a.since, "next": a.next, "entries": entries})
}

fn sign_in_request(d: &mut Draw) -> SignInRequest {
    let issued_at = 1_800_000_000 + d.below(10_000_000);
    let n = 1 + d.below(SIGN_IN_MAX_ALGS as u64) as usize;
    let mut algs: Vec<u16> = Vec::new();
    while algs.len() < n {
        let a = if d.below(3) == 0 { 1 + d.below(0xFFFF) as u16 } else { 1 + d.below(3) as u16 };
        if !algs.contains(&a) {
            algs.push(a);
        }
    }
    SignInRequest {
        query_id: d.bytes(),
        origin: ORIGINS[d.below(ORIGINS.len() as u64) as usize].into(),
        nonce: d.bytes(),
        issued_at,
        expires: issued_at + 1 + d.below(SIGN_IN_MAX_VALIDITY),
        algs,
    }
}

/// One body of each type, with its fields and the network it is checked
/// under.
fn bodies(i: u32) -> Vec<Value> {
    let mut d = Draw::new("bodies", i);
    let mut out = Vec::new();
    let req = AccessRequest { request_id: d.bytes(), modules: Modules::from_bits(u32::from_be_bytes(d.bytes())) };
    out.push(json!({"type": 0x40, "body": h(&req.encode()), "request_id": h(&req.request_id), "modules": req.modules.bits()}));
    let supported = Modules::from_bits(d.below(32) as u32);
    let granted = supported.intersection(Modules::from_bits(d.below(32) as u32));
    let since = if granted.contains(Modules::FULL_HISTORY) { 1 + d.below(2_000_000_000) } else { 0 };
    let rid = if d.below(4) == 0 { [0; 16] } else { d.bytes() };
    let g = AccessGrant { request_id: rid, supported, granted, since };
    out.push(json!({"type": 0x41, "body": h(&g.encode().unwrap()), "request_id": h(&rid), "supported": supported.bits(),
                    "granted": granted.bits(), "since": since}));
    let q = AddressQuery { query_id: d.bytes() };
    out.push(json!({"type": 0x42, "body": h(&q.encode()), "query_id": h(&q.query_id)}));
    let (net, nt) = if d.below(2) == 0 { (Network::Main, NetworkType::Main) } else { (Network::Test, NetworkType::Test) };
    let mut items = vec![Uitem::Data(Receiver::Orchard(d.bytes()))];
    if d.below(2) == 0 {
        items.push(Uitem::Data(Receiver::Sapling(d.bytes())));
    }
    let address = unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&nt);
    let a = AddressAnswer { query_id: d.bytes(), address };
    out.push(json!({"type": 0x43, "body": h(&a.encode(net).unwrap()), "query_id": h(&a.query_id), "address": a.address,
                    "network": u8::from(net == Network::Test)}));
    let r = sign_in_request(&mut d);
    out.push(json!({"type": 0x44, "body": h(&r.encode().unwrap()), "query_id": h(&r.query_id), "origin": r.origin,
                    "nonce": h(&r.nonce), "issued_at": r.issued_at, "expires": r.expires, "algs": r.algs}));
    let p = if d.below(3) == 0 {
        SignInPart { query_id: d.bytes(), status: 1 + d.below(2) as u8, alg: 0, part: 0, parts: 1, bytes: vec![] }
    } else {
        let parts = 1 + d.below(255) as u8;
        let len = 1 + d.below(SIGN_IN_PART_MAX as u64) as usize;
        let (alg, part) = (1 + d.below(0xFFFF) as u16, d.below(parts as u64) as u8);
        SignInPart { query_id: d.bytes(), status: 0, alg, part, parts, bytes: d.vec(len) }
    };
    out.push(json!({"type": 0x45, "body": h(&p.encode().unwrap()), "query_id": h(&p.query_id), "status": p.status,
                    "alg": p.alg, "part": p.part, "parts": p.parts, "bytes": h(&p.bytes)}));
    let cursor = if d.below(2) == 0 { 0 } else { d.u64() };
    let hq = HistoryQuery { query_id: d.bytes(), cursor };
    out.push(json!({"type": 0x46, "body": h(&hq.encode()), "query_id": h(&hq.query_id), "cursor": hq.cursor}));
    let ha = history_answer(&mut d);
    let mut v = history_json(&ha);
    v["type"] = json!(0x47);
    v["body"] = json!(h(&ha.encode().unwrap()));
    out.push(v);
    out
}

/// The core's verdict on `body` as a message of type `ty`, under the
/// network of the body it came from.
fn decide(ty: u64, body: &[u8], from: &Value) -> String {
    let net = if from["network"] == 0 { Network::Main } else { Network::Test };
    match ty {
        0x40 => verdict(AccessRequest::decode(body)),
        0x41 => verdict(AccessGrant::decode(body)),
        0x42 => verdict(AddressQuery::decode(body)),
        0x43 => verdict(AddressAnswer::decode(body, net)),
        0x44 => verdict(SignInRequest::decode(body)),
        0x45 => verdict(SignInPart::decode(body)),
        0x46 => verdict(HistoryQuery::decode(body)),
        _ => verdict(HistoryAnswer::decode(body)),
    }
}

/// Each body with one byte set to a drawn value (once within its first 60
/// bytes, where the fixed fields are, once anywhere), cut short, or one
/// byte longer; the core decides each.
fn mutations(i: u32, bodies: &[Value]) -> Vec<Value> {
    let mut d = Draw::new("mutations", i);
    let mut out = Vec::new();
    for b in bodies {
        let ty = b["type"].as_u64().unwrap();
        let body = hex::decode(b["body"].as_str().unwrap()).unwrap();
        for k in 0..4 {
            let mut m = body.clone();
            match k {
                0 => {
                    let at = d.below(m.len().min(60) as u64) as usize;
                    m[at] = d.bytes::<1>()[0];
                }
                1 => {
                    let at = d.below(m.len() as u64) as usize;
                    m[at] = d.bytes::<1>()[0];
                }
                2 => m.truncate(d.below(m.len() as u64) as usize),
                _ => m.push(d.bytes::<1>()[0]),
            }
            out.push(mutated(ty, m, b));
        }
        for m in targeted(ty, &body) {
            out.push(mutated(ty, m, b));
        }
    }
    out
}

fn mutated(ty: u64, m: Vec<u8>, from: &Value) -> Value {
    let mut v = json!({"type": ty, "body": h(&m), "verdict": decide(ty, &m, from)});
    if !from["network"].is_null() {
        v["network"] = from["network"].clone();
    }
    v
}

/// Edits at known offsets that reach rules a random byte rarely does: a
/// zero or repeated algorithm id; a signed part of algorithm 0 or with no
/// bytes; a zero or repeated txid.
fn targeted(ty: u64, body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let n = body.len();
    match ty {
        0x44 => {
            // query_id 16, origin str16, nonce 32, issued_at 8, expires 8, count u16, ids
            let origin = u16::from_be_bytes([body[16], body[17]]) as usize;
            let at = 18 + origin + 48;
            let count = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
            let mut zero = body.to_vec();
            zero[n - 2..].fill(0);
            out.push(zero);
            if count >= 2 {
                let mut twice = body.to_vec();
                twice.copy_within(at + 2..at + 4, n - 2);
                out.push(twice);
            }
        }
        0x45 if body[16] == 0 => {
            // query_id 16, status 1, alg 2, part 1, parts 1, length u16, bytes
            let mut alg0 = body.to_vec();
            alg0[17..19].fill(0);
            out.push(alg0);
            let mut empty = body[..22].to_vec();
            empty.extend_from_slice(&[0, 0]);
            out.push(empty);
        }
        0x47 => {
            // query_id 16, status 1, since 8, next 8, count u16, entries of 61 (txid first)
            let entries = u16::from_be_bytes([body[33], body[34]]) as usize;
            if entries >= 1 {
                let mut zero = body.to_vec();
                zero[35..67].fill(0);
                out.push(zero);
            }
            if entries >= 2 {
                let mut twice = body.to_vec();
                twice.copy_within(35..67, 35 + 61);
                out.push(twice);
            }
        }
        _ => {}
    }
    out
}

/// Unified Addresses of drawn receiver sets, in both revisions and in the
/// forms that are not their encoding, and an address of every other kind,
/// each decided on every network by the core's ACCESS §4 rule.
fn addresses(i: u32) -> Vec<Value> {
    let mut d = Draw::new("addresses", i);
    let nets = [NetworkType::Main, NetworkType::Test, NetworkType::Regtest];
    let mut list = Vec::new();
    for _ in 0..8 {
        let mut items = Vec::new();
        if d.below(4) != 0 {
            items.push(Uitem::Data(Receiver::Orchard(d.bytes())));
        }
        if d.below(2) == 0 {
            items.push(Uitem::Data(Receiver::Sapling(d.bytes())));
        }
        match d.below(6) {
            0 => items.push(Uitem::Data(Receiver::P2pkh(d.bytes()))),
            1 => items.push(Uitem::Data(Receiver::P2sh(d.bytes()))),
            2 => items.push(Uitem::Data(Receiver::Unknown { typecode: 0x05 + d.below(0x40) as u32, data: d.vec(32) })),
            3 => items.push(Uitem::Data(Receiver::Unknown { typecode: 0x04, data: d.vec(33) })),
            _ => {}
        }
        let revision = if d.below(2) == 0 { Revision::R0 } else { Revision::R2 };
        let nt = nets[d.below(3) as usize];
        let Ok(ua) = unified::Address::try_from_items(revision, items) else { continue };
        let address = ua.encode(&nt);
        match d.below(6) {
            0 => list.push(address.to_uppercase()),
            1 => list.push(format!(" {address}")),
            2 => list.push(format!("{address}\n")),
            _ => {}
        }
        list.push(address);
    }
    for nt in nets {
        list.push(ZcashAddress::from_sapling(nt, d.bytes()).encode());
        list.push(ZcashAddress::from_tex(nt, d.bytes()).encode());
        list.push(ZcashAddress::from_transparent_p2pkh(nt, d.bytes()).encode());
        list.push(ZcashAddress::from_transparent_p2sh(nt, d.bytes()).encode());
        list.push(ZcashAddress::from_sprout(nt, d.bytes()).encode());
    }
    let mut out = Vec::new();
    for address in list {
        for (net, n) in [(Network::Main, 0), (Network::Test, 1), (Network::Regtest, 2)] {
            out.push(json!({"address": address, "network": n, "verdict": verdict(check_session_address(&address, net))}));
        }
    }
    out
}

fn sign_in_case(i: u32) -> Value {
    let mut d = Draw::new("sign-in", i);
    let seed_len = 32 + d.below(33) as usize;
    let seed = d.vec(seed_len);
    let account = if d.below(4) == 0 { (1 << 31) - 1 } else { d.below(1000) as u32 };
    let mut req = sign_in_request(&mut d);
    // each registered algorithm in turn, placed among the others
    let want = 1 + (i % 3) as u16;
    req.algs.retain(|a| SignInAlg::from_id(*a).is_none());
    req.algs.truncate(SIGN_IN_MAX_ALGS - 1);
    let at = d.below(req.algs.len() as u64 + 1) as usize;
    req.algs.insert(at, want);
    let rnd: [u8; 32] = d.bytes();
    let now = req.issued_at + d.below(req.expires - req.issued_at + 1);
    let alg = req.chosen_alg().unwrap();
    assert_eq!(alg.id(), want);
    let xi = sign_in_seed(&seed, account, alg, &req.origin).unwrap();
    let outcome = sign_in(&seed, account, &req, now, rnd).unwrap();
    let SignInOutcome::Signed { public_key, signature, .. } = &outcome else { unreachable!() };
    let parts: Vec<String> = sign_in_parts(req.query_id, &outcome).iter().map(|p| h(&p.encode().unwrap())).collect();
    json!({"seed": h(&seed), "account": account, "query_id": h(&req.query_id), "origin": req.origin,
           "nonce": h(&req.nonce), "issued_at": req.issued_at, "expires": req.expires, "algs": req.algs,
           "now": now, "rnd": h(&rnd), "alg": alg.id(), "xi": h(&xi[..]), "public_key": h(public_key),
           "signature": h(signature), "parts": parts})
}

fn main() {
    let n: u32 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(16);
    let mut all_bodies = Vec::new();
    let mut all_mutations = Vec::new();
    for i in 0..n {
        let b = bodies(i);
        all_mutations.extend(mutations(i, &b));
        all_bodies.extend(b);
    }
    let addrs: Vec<Value> = (0..n).flat_map(addresses).collect();
    let signs: Vec<Value> = (0..n.clamp(3, 12)).map(sign_in_case).collect();
    let out = json!({
        "sign_in_context": String::from_utf8(SIGN_IN_CONTEXT.to_vec()).unwrap(),
        "key_context": String::from_utf8(SIGN_IN_KEY_CONTEXT.to_vec()).unwrap(),
        "zip_number": SIGN_IN_ZIP_NUMBER,
        "bodies": all_bodies,
        "mutations": all_mutations,
        "addresses": addrs,
        "sign_in": signs,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
