//! Writes Unified Address vectors as JSON: revision 0 and revision 2
//! encodings on each network, a Sapling and a TEX address on each, the §6.2
//! rule 1/2/7 outcome the core gives each one as a payee, the encoding a
//! request sends it in, and its ACCESS §4 outcome as a session address.
//! Every accepted payee has receivers a wallet can pay (examples/receivers).
//! Used by the differential lane (diff/connect_ref.py).
//!
//! cargo run --example ua_vectors > tests/vectors/ua-revisions.json
//!
//! Well-formed addresses are encoded by zcash_address 0.15.1; malformed
//! ones are framed here (items, 16-byte HRP padding, F4Jumble, Bech32m),
//! since the crate refuses to encode them. Every outcome is the core's.

mod receivers;

use receivers::{ORCHARD, SAPLING};
use serde_json::{Value, json};
use zcash_address::unified::{self, Encoding, MetadataItem, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zeconnect::Error;
use zeconnect::access::check_session_address;
use zeconnect::messages::{MAX_MONEY_ZAT, Network};
use zeconnect::payment::{PaymentSpec, build_request, check_payee, check_request};

/// HRPs of zcash_address 0.15.1 `src/constants.rs`: (R0, R2 shielded-only,
/// R2 transparent-including).
fn hrps(n: Network) -> (&'static str, &'static str, &'static str) {
    match n {
        Network::Main => ("u", "zu", "tu"),
        Network::Test => ("utest", "zutest", "tutest"),
        Network::Regtest => ("uregtest", "zuregtest", "turegtest"),
    }
}

fn net_type(n: Network) -> NetworkType {
    match n {
        Network::Main => NetworkType::Main,
        Network::Test => NetworkType::Test,
        Network::Regtest => NetworkType::Regtest,
    }
}

fn net_u8(n: Network) -> u8 {
    match n {
        Network::Main => 0,
        Network::Test => 1,
        Network::Regtest => 2,
    }
}

fn encode(rev: Revision, n: Network, items: Vec<Uitem<Receiver>>) -> String {
    unified::Address::try_from_items(rev, items).unwrap().encode(&net_type(n))
}

fn compact(v: u64, out: &mut Vec<u8>) {
    match v {
        0..=0xFC => out.push(v as u8),
        0xFD..=0xFFFF => {
            out.push(0xFD);
            out.extend_from_slice(&(v as u16).to_le_bytes());
        }
        _ => {
            out.push(0xFE);
            out.extend_from_slice(&(v as u32).to_le_bytes());
        }
    }
}

/// Raw items (typecode, data) in the order given, padded with `pad_hrp`,
/// jumbled and encoded under `hrp`.
fn frame(hrp: &str, pad_hrp: &str, items: &[(u64, Vec<u8>)]) -> String {
    let mut raw = Vec::new();
    for (tc, data) in items {
        compact(*tc, &mut raw);
        compact(data.len() as u64, &mut raw);
        raw.extend_from_slice(data);
    }
    frame_raw(hrp, pad_hrp, raw)
}

/// `raw`, the encoded items, padded, jumbled and encoded as [`frame`] does.
fn frame_raw(hrp: &str, pad_hrp: &str, mut raw: Vec<u8>) -> String {
    let mut pad = [0u8; 16];
    pad[..pad_hrp.len()].copy_from_slice(pad_hrp.as_bytes());
    raw.extend_from_slice(&pad);
    let jumbled = f4jumble::f4jumble(&raw).unwrap();
    bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse(hrp).unwrap(), &jumbled).unwrap()
}

/// The core's outcome for `addr` checked against `n`: an Orchard receiver
/// needs `nu63`, a transparent address the caller's leave (§6.2 rules 1, 7).
fn outcome(addr: &str, n: Network) -> &'static str {
    match check_payee(addr, n, true, true) {
        Ok((_, false)) => match check_payee(addr, n, false, true) {
            Err(Error::OrchardNeedsNu63) => "orchard",
            other => panic!("{addr}: {other:?} without nu63"),
        },
        Ok((_, true)) => match check_payee(addr, n, true, false) {
            Err(Error::NotShielded) => "transparent",
            other => panic!("{addr}: {other:?} not allowed"),
        },
        Err(Error::NotShielded) => "NotShielded",
        Err(Error::WrongNetwork) => "WrongNetwork",
        Err(e) => panic!("{addr}: {e:?}"),
    }
}

/// The core's ACCESS §4 outcome for `addr` as a session address on `n`.
fn session(addr: &str, n: Network) -> &'static str {
    match check_session_address(addr, n) {
        Ok(()) => "ok",
        Err(Error::NotShielded) => "NotShielded",
        Err(Error::WrongNetwork) => "WrongNetwork",
        Err(e) => panic!("{addr}: {e:?}"),
    }
}

/// The address the wallet reads from a request built for `addr`, and from
/// one that carries `addr` itself.
fn sent(addr: &str, n: Network) -> String {
    let spec = PaymentSpec { address: addr.into(), amount_zat: 1, label: None, transparent: true };
    let built = build_request(&[spec], n, MAX_MONEY_ZAT, false, true, 0).unwrap();
    let read = |uri: &str| check_request(uri, n, MAX_MONEY_ZAT, false, true, 0).unwrap().remove(0).address;
    let address = read(&built);
    assert!(built.starts_with(&format!("zcash:{address}?")), "{built}");
    assert_eq!(read(&format!("zcash:{addr}?amount=1")), address);
    address
}

fn main() {
    let orchard = |b: u8| ORCHARD[b as usize % ORCHARD.len()];
    let sapling = |b: u8| SAPLING[b as usize % SAPLING.len()];
    let o = |b: u8| (3u64, orchard(b).to_vec());
    let s = |b: u8| (2u64, sapling(b).to_vec());
    // ZIP 273: a scheme byte and a 32-byte commitment
    let pq = |b: u8| (4u64, [vec![1], vec![b + 1; 32]].concat());
    let unknown = |len: usize| (0x30u64, vec![1; len]);
    let t = |b: u8| (0u64, vec![b; 20]);
    let p2sh = |b: u8| (1u64, vec![b; 20]);
    let (mut out, mut session_out): (Vec<Value>, Vec<Value>) = Default::default();
    let nets = [Network::Main, Network::Test, Network::Regtest];
    for (i, &n) in nets.iter().enumerate() {
        let other = nets[(i + 1) % 3];
        let b58_other = if n == Network::Main { Network::Test } else { Network::Main };
        let (r0, zu, tu) = hrps(n);
        let b = i as u8 * 16;
        let d = |r: Receiver| Uitem::Data(r);
        let m = |x: MetadataItem| Uitem::Metadata(x);
        // (name, address, intended outcome)
        let cases: Vec<(&str, String, &str)> = vec![
            ("r2 orchard", encode(Revision::R2, n, vec![d(Receiver::Orchard(orchard(b + 1)))]), "orchard"),
            ("r2 sapling", encode(Revision::R2, n, vec![d(Receiver::Sapling(sapling(b + 2)))]), "NotShielded"),
            ("r2 sapling+orchard, expiry height", encode(Revision::R2, n, vec![
                d(Receiver::Sapling(sapling(b + 3))), d(Receiver::Orchard(orchard(b + 4))), m(MetadataItem::ExpiryHeight(3_000_000)),
            ]), "orchard"),
            ("r2 orchard, expiry time", encode(Revision::R2, n, vec![
                d(Receiver::Orchard(orchard(b + 5))), m(MetadataItem::ExpiryTime(1_900_000_000)),
            ]), "orchard"),
            ("r2 sapling, should-understand metadata 0xC0", encode(Revision::R2, n, vec![
                d(Receiver::Sapling(sapling(b + 6))), m(MetadataItem::Unknown { typecode: 0xC0, data: vec![9; 5] }),
            ]), "NotShielded"),
            ("r2 p2pkh+orchard (tu)", encode(Revision::R2, n, vec![d(Receiver::P2pkh([b + 7; 20])), d(Receiver::Orchard(orchard(b + 8)))]), "orchard"),
            ("r2 p2pkh+unknown data (tu)", encode(Revision::R2, n, vec![
                d(Receiver::P2pkh([b + 9; 20])), d(Receiver::Unknown { typecode: 0x30, data: vec![1; 20] }),
            ]), "NotShielded"),
            ("r2 orchard+unknown data 0x30", encode(Revision::R2, n, vec![
                d(Receiver::Orchard(orchard(b + 10))), d(Receiver::Unknown { typecode: 0x30, data: vec![1; 10] }),
            ]), "orchard"),
            ("r2 unknown data only", encode(Revision::R2, n, vec![d(Receiver::Unknown { typecode: 0x30, data: vec![1; 40] })]), "NotShielded"),
            ("r0 orchard", encode(Revision::R0, n, vec![d(Receiver::Orchard(orchard(b + 11)))]), "orchard"),
            ("r0 sapling, should-understand metadata 0xC0", encode(Revision::R0, n, vec![
                d(Receiver::Sapling(sapling(b + 12))), m(MetadataItem::Unknown { typecode: 0xC0, data: vec![9; 5] }),
            ]), "NotShielded"),
            ("r2 orchard on another network", encode(Revision::R2, other, vec![d(Receiver::Orchard(orchard(b + 13)))]), "WrongNetwork"),
            ("r2 p2pkh+sapling (tu) on another network", encode(Revision::R2, other, vec![
                d(Receiver::P2pkh([b + 14; 20])), d(Receiver::Sapling(sapling(b + 14))),
            ]), "WrongNetwork"),
            // framed here: the crate refuses to encode these
            ("zu holding a p2pkh receiver", frame(zu, zu, &[t(b), o(b)]), "NotShielded"),
            ("zu, must-understand metadata 0xE2", frame(zu, zu, &[o(b), (0xE2, vec![1; 4])]), "NotShielded"),
            ("r0, expiry height", frame(r0, r0, &[o(b), (0xE0, vec![1; 4])]), "NotShielded"),
            ("zu, items out of order", frame(zu, zu, &[o(b), s(b)]), "NotShielded"),
            ("zu, duplicate orchard", frame(zu, zu, &[o(b), o(b + 1)]), "NotShielded"),
            ("zu, expiry height of 3 bytes", frame(zu, zu, &[o(b), (0xE0, vec![1; 3])]), "NotShielded"),
            ("zu, expiry time of 4 bytes", frame(zu, zu, &[o(b), (0xE1, vec![1; 4])]), "NotShielded"),
            ("zu, orchard receiver of 42 bytes", frame(zu, zu, &[(3, vec![b; 42])]), "NotShielded"),
            ("zu padded with the r0 hrp", frame(zu, r0, &[o(b)]), "NotShielded"),
            ("tu, p2pkh and p2sh", frame(tu, tu, &[t(b), p2sh(b), o(b)]), "NotShielded"),
            ("zu, metadata only", frame(zu, zu, &[(0xC0, vec![1; 40])]), "NotShielded"),
            ("zu of another network holding a p2pkh receiver", frame(hrps(other).1, hrps(other).1, &[t(b), o(b)]), "NotShielded"),
            ("zu framed, orchard", frame(zu, zu, &[o(b + 15)]), "orchard"),
            ("tu framed, p2pkh+sapling+expiry", frame(tu, tu, &[t(b), s(b), (0xE0, vec![1; 4])]), "NotShielded"),
            // ZIP 219: no value enters the Sapling pool from NU8
            ("sapling address", ZcashAddress::from_sapling(net_type(n), sapling(b + 2)).encode(), "NotShielded"),
            ("r0 p2pkh+sapling", encode(Revision::R0, n, vec![d(Receiver::P2pkh([b + 7; 20])), d(Receiver::Sapling(sapling(b + 7)))]), "NotShielded"),
            ("sapling address on another network", ZcashAddress::from_sapling(net_type(other), sapling(b + 2)).encode(), "WrongNetwork"),
            ("tex address", ZcashAddress::from_tex(net_type(n), [b + 1; 20]).encode(), "NotShielded"),
            ("tex address on another network", ZcashAddress::from_tex(net_type(other), [b + 1; 20]).encode(), "WrongNetwork"),
            // ZIP 316: an all-uppercase string is its lowercase form
            ("r0 orchard, uppercase", frame(r0, r0, &[o(b + 1)]).to_uppercase(), "orchard"),
            ("zu orchard, uppercase", frame(zu, zu, &[o(b + 2)]).to_uppercase(), "orchard"),
            ("tu p2pkh+orchard, uppercase", frame(tu, tu, &[t(b), o(b + 3)]).to_uppercase(), "orchard"),
            ("r0 orchard, uppercase prefix only", {
                let a = frame(r0, r0, &[o(b + 1)]);
                a[..r0.len()].to_uppercase() + &a[r0.len()..]
            }, "NotShielded"),
            // a tu address stays one whatever receivers it holds
            ("tu orchard", frame(tu, tu, &[o(b + 4)]), "orchard"),
            ("tu orchard+unknown data 0x30", frame(tu, tu, &[o(b + 5), unknown(10)]), "orchard"),
            ("zu orchard+unknown data 0x30", frame(zu, zu, &[o(b + 6), unknown(10)]), "orchard"),
            // typecode 0x04 is transparent (ZIP 273)
            ("tu orchard+0x04", frame(tu, tu, &[o(b + 7), pq(b)]), "orchard"),
            ("r0 orchard+0x04", frame(r0, r0, &[o(b + 8), pq(b)]), "orchard"),
            ("zu orchard+0x04", frame(zu, zu, &[o(b + 9), pq(b)]), "NotShielded"),
            ("tu 0x04 only", frame(tu, tu, &[pq(b)]), "NotShielded"),
            ("tu orchard+0x04 of 32 bytes", frame(tu, tu, &[o(b), (4, vec![1; 32])]), "NotShielded"),
            ("tu p2pkh+orchard+0x04", frame(tu, tu, &[t(b), o(b), pq(b)]), "NotShielded"),
            ("tu sapling+orchard+0x04", frame(tu, tu, &[s(b), o(b), pq(b)]), "NotShielded"),
            // revision 0 needs a Sapling or Orchard item: malformed on any network
            ("r0 p2pkh+unknown data 0x30", frame(r0, r0, &[t(b), unknown(20)]), "NotShielded"),
            ("r0 p2pkh+unknown data 0x30 of another network", {
                let hrp = hrps(other).0;
                frame(hrp, hrp, &[t(b), unknown(20)])
            }, "NotShielded"),
            // the shortest Unified Address, 38 bytes before Bech32m
            ("tu p2pkh only", frame(tu, tu, &[t(b)]), "NotShielded"),
            ("tu p2pkh only of another network", {
                let hrp = hrps(other).2;
                frame(hrp, hrp, &[t(b)])
            }, "WrongNetwork"),
            // Base58Check, whose prefixes regtest shares with test
            ("transparent p2pkh address", ZcashAddress::from_transparent_p2pkh(net_type(n), [b + 1; 20]).encode(), "transparent"),
            ("transparent p2sh address", ZcashAddress::from_transparent_p2sh(net_type(n), [b + 1; 20]).encode(), "transparent"),
            ("sprout address", ZcashAddress::from_sprout(net_type(n), [b + 1; 64]).encode(), "NotShielded"),
            ("transparent p2pkh address on another network", ZcashAddress::from_transparent_p2pkh(net_type(b58_other), [b + 1; 20]).encode(), "WrongNetwork"),
            ("sprout address on another network", ZcashAddress::from_sprout(net_type(b58_other), [b + 1; 64]).encode(), "WrongNetwork"),
            // compactSize has one form for each value
            ("zu, typecode in 3 bytes", frame_raw(zu, zu, [&[0xFD, 3, 0, 43][..], &orchard(b)].concat()), "NotShielded"),
            ("zu, length in 3 bytes", frame_raw(zu, zu, [&[3, 0xFD, 43, 0][..], &orchard(b)].concat()), "NotShielded"),
            ("zu, typecode above 0x02000000", frame(zu, zu, &[o(b), (0x0200_0001, vec![1; 5])]), "NotShielded"),
        ];
        for (name, addr, want) in cases {
            let got = outcome(&addr, n);
            assert_eq!(got, want, "{name}: {addr}");
            let sent = matches!(got, "orchard" | "transparent").then(|| sent(&addr, n));
            let as_sent = if got == "transparent" { addr.clone() } else { addr.to_lowercase() };
            assert!(sent.as_ref().is_none_or(|s| *s == as_sent), "{name}: {addr} sent as {sent:?}");
            // as a session address: also no transparent receiver, and the exact encoding
            let transparent = name.contains("p2pkh") || name.contains("0x04");
            let want = match want {
                "orchard" if transparent || name.contains("uppercase") => "NotShielded",
                "orchard" => "ok",
                "transparent" => "NotShielded",
                other => other,
            };
            let as_session = session(&addr, n);
            assert_eq!(as_session, want, "{name} as a session address: {addr}");
            out.push(json!({ "name": name, "address": addr, "network": net_u8(n), "outcome": got, "sent": sent, "session": as_session }));
        }
        let a = frame(r0, r0, &[o(b + 1)]);
        for (name, addr, want) in [
            ("the encoding", a.clone(), "ok"),
            ("space before", format!(" {a}"), "NotShielded"),
            ("space after", format!("{a} "), "NotShielded"),
            ("line feed after", format!("{a}\n"), "NotShielded"),
            ("tab before", format!("\t{a}"), "NotShielded"),
            ("no-break space before", format!("\u{a0}{a}"), "NotShielded"),
        ] {
            let got = session(&addr, n);
            assert_eq!(got, want, "{name}: {addr:?}");
            session_out.push(json!({ "name": name, "address": addr, "network": net_u8(n), "session": got }));
        }
    }
    println!("{}", serde_json::to_string_pretty(&json!({ "addresses": out, "session_addresses": session_out })).unwrap());
}
