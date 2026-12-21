//! Writes Unified Address vectors as JSON: revision 0 and revision 2
//! encodings on each network, a Sapling address on each, and the §6.2
//! rule 1/2/7 outcome the core gives each one. Used by the differential lane (diff/connect_ref.py).
//!
//! cargo run --example ua_vectors > tests/vectors/ua-revisions.json
//!
//! Well-formed addresses are encoded by zcash_address 0.14.0; malformed
//! ones are framed here (items, 16-byte HRP padding, F4Jumble, Bech32m),
//! since the crate refuses to encode them. Every outcome is the core's.

use serde_json::{Value, json};
use zcash_address::unified::{self, Encoding, MetadataItem, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zeconnect::Error;
use zeconnect::messages::Network;
use zeconnect::payment::check_payee;

/// HRPs of zcash_address 0.14.0 `src/constants.rs`: (R0, R2 shielded-only,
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
    let mut pad = [0u8; 16];
    pad[..pad_hrp.len()].copy_from_slice(pad_hrp.as_bytes());
    raw.extend_from_slice(&pad);
    let jumbled = f4jumble::f4jumble(&raw).unwrap();
    bech32::encode::<bech32::Bech32m>(bech32::Hrp::parse(hrp).unwrap(), &jumbled).unwrap()
}

/// The core's outcome for `addr` checked against `n`. Every payable
/// address has an Orchard receiver, so it needs `nu63` (§6.2 rules 1, 7).
fn outcome(addr: &str, n: Network) -> &'static str {
    match check_payee(addr, n, true) {
        Ok(_) => match check_payee(addr, n, false) {
            Err(Error::OrchardNeedsNu63) => "orchard",
            other => panic!("{addr}: {other:?} without nu63"),
        },
        Err(Error::NotShielded) => "NotShielded",
        Err(Error::WrongNetwork) => "WrongNetwork",
        Err(e) => panic!("{addr}: {e:?}"),
    }
}

fn main() {
    let o = |b: u8| (3u64, vec![b; 43]);
    let s = |b: u8| (2u64, vec![b; 43]);
    let t = |b: u8| (0u64, vec![b; 20]);
    let p2sh = |b: u8| (1u64, vec![b; 20]);
    let mut out: Vec<Value> = Vec::new();
    let nets = [Network::Main, Network::Test, Network::Regtest];
    for (i, &n) in nets.iter().enumerate() {
        let other = nets[(i + 1) % 3];
        let (r0, zu, tu) = hrps(n);
        let b = i as u8 * 16;
        let d = |r: Receiver| Uitem::Data(r);
        let m = |x: MetadataItem| Uitem::Metadata(x);
        // (name, address, intended outcome)
        let cases: Vec<(&str, String, &str)> = vec![
            ("r2 orchard", encode(Revision::R2, n, vec![d(Receiver::Orchard([b + 1; 43]))]), "orchard"),
            ("r2 sapling", encode(Revision::R2, n, vec![d(Receiver::Sapling([b + 2; 43]))]), "NotShielded"),
            ("r2 sapling+orchard, expiry height", encode(Revision::R2, n, vec![
                d(Receiver::Sapling([b + 3; 43])), d(Receiver::Orchard([b + 4; 43])), m(MetadataItem::ExpiryHeight(3_000_000)),
            ]), "orchard"),
            ("r2 orchard, expiry time", encode(Revision::R2, n, vec![
                d(Receiver::Orchard([b + 5; 43])), m(MetadataItem::ExpiryTime(1_900_000_000)),
            ]), "orchard"),
            ("r2 sapling, should-understand metadata 0xC0", encode(Revision::R2, n, vec![
                d(Receiver::Sapling([b + 6; 43])), m(MetadataItem::Unknown { typecode: 0xC0, data: vec![9; 5] }),
            ]), "NotShielded"),
            ("r2 p2pkh+orchard (tu)", encode(Revision::R2, n, vec![d(Receiver::P2pkh([b + 7; 20])), d(Receiver::Orchard([b + 8; 43]))]), "orchard"),
            ("r2 p2pkh+unknown data (tu)", encode(Revision::R2, n, vec![
                d(Receiver::P2pkh([b + 9; 20])), d(Receiver::Unknown { typecode: 0x30, data: vec![1; 20] }),
            ]), "NotShielded"),
            ("r2 orchard+unknown data 0x30", encode(Revision::R2, n, vec![
                d(Receiver::Orchard([b + 10; 43])), d(Receiver::Unknown { typecode: 0x30, data: vec![1; 10] }),
            ]), "orchard"),
            ("r2 unknown data only", encode(Revision::R2, n, vec![d(Receiver::Unknown { typecode: 0x30, data: vec![1; 40] })]), "NotShielded"),
            ("r0 orchard", encode(Revision::R0, n, vec![d(Receiver::Orchard([b + 11; 43]))]), "orchard"),
            ("r0 sapling, should-understand metadata 0xC0", encode(Revision::R0, n, vec![
                d(Receiver::Sapling([b + 12; 43])), m(MetadataItem::Unknown { typecode: 0xC0, data: vec![9; 5] }),
            ]), "NotShielded"),
            ("r2 orchard on another network", encode(Revision::R2, other, vec![d(Receiver::Orchard([b + 13; 43]))]), "WrongNetwork"),
            ("r2 p2pkh+sapling (tu) on another network", encode(Revision::R2, other, vec![
                d(Receiver::P2pkh([b + 14; 20])), d(Receiver::Sapling([b + 14; 43])),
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
            ("sapling address", ZcashAddress::from_sapling(net_type(n), [b + 2; 43]).encode(), "NotShielded"),
            ("r0 p2pkh+sapling", encode(Revision::R0, n, vec![d(Receiver::P2pkh([b + 7; 20])), d(Receiver::Sapling([b + 7; 43]))]), "NotShielded"),
            ("sapling address on another network", ZcashAddress::from_sapling(net_type(other), [b + 2; 43]).encode(), "WrongNetwork"),
        ];
        for (name, addr, want) in cases {
            let got = outcome(&addr, n);
            assert_eq!(got, want, "{name}: {addr}");
            out.push(json!({ "name": name, "address": addr, "network": net_u8(n), "outcome": got }));
        }
    }
    println!("{}", serde_json::to_string_pretty(&json!({ "addresses": out })).unwrap());
}
