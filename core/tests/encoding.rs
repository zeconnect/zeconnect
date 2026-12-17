//! Strict encoding: codec blocks, offers, hellos, results.

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::Error;
use zeconnect::codec::{Reader, Writer, block, unblock};
use zeconnect::messages::*;
use zeconnect::offer::Offer;

#[test]
fn block_bounds() {
    assert_eq!(block(8, b"abcdef").unwrap().len(), 8); // exactly n-2 fits
    assert_eq!(block(8, b"abcdefg"), Err(Error::TooLarge)); // one past
    assert_eq!(unblock(&block(8, b"").unwrap()).unwrap(), b""); // empty body
    let mut b = block(8, b"ab").unwrap();
    assert_eq!(unblock(&b).unwrap(), b"ab");
    b[7] = 1; // non-zero padding
    assert!(unblock(&b).is_err());
    assert!(unblock(&[0x00, 0x07, 1, 2, 3]).is_err()); // length past end
    assert!(unblock(&[0x00]).is_err());
}

#[test]
fn reader_refuses_trailing_truncated_and_bad_utf8() {
    let mut w = Writer::default();
    w.str16("hé", 1, 64).unwrap();
    let mut r = Reader::new(&w.0);
    assert_eq!(r.str16(1, 64).unwrap(), "hé");
    r.finish().unwrap();

    let mut extra = w.0.clone();
    extra.push(0);
    let mut r = Reader::new(&extra);
    r.str16(1, 64).unwrap();
    assert_eq!(r.finish(), Err(Error::Malformed("trailing bytes")));

    assert!(Reader::new(&[0x00, 0x05, b'a']).str16(0, 64).is_err()); // truncated
    assert!(Reader::new(&[0x00, 0x02, 0xC3, 0x28]).str16(0, 64).is_err()); // invalid UTF-8
    assert!(Reader::new(&[0x00, 0x00]).str16(1, 64).is_err()); // below min
    let long = "a".repeat(65);
    assert!(Writer::default().str16(&long, 1, 64).is_err()); // above max
    assert!(Writer::default().str16(&"a".repeat(64), 1, 64).is_ok()); // at max
}

fn offer() -> Offer {
    Offer {
        psk: [7; 32],
        commit: [9; 32],
        expiry: 1_800_000_000,
        relay: "https://relay.example".into(),
        ohttp_relay: "https://ohttp.example".into(),
        keys_hash: [5; 32],
        app_name: "Example App".into(),
    }
}

#[test]
fn offer_roundtrip_and_refusals() {
    let mut o = offer();
    o.app_name = "Example App 2".into(); // 163 bytes
    let text = o.to_text().unwrap();
    assert!(text.starts_with("zeconnect1:"));
    let (back, bytes) = Offer::from_text(&text).unwrap();
    assert_eq!(back, o);
    assert_eq!(bytes, o.encode().unwrap());

    // wrong prefix, padding, trailing byte, wrong version
    assert!(Offer::from_text(&text.replacen("zeconnect1:", "zeconnect2:", 1)).is_err());
    assert!(Offer::from_text(&format!("{text}=")).is_err());
    let mut b = o.encode().unwrap();
    b.push(0);
    assert!(Offer::decode(&b).is_err());
    // 0x02 is the layout before the code nonces (§4); every other value is unknown
    for v in [0u8, 1, 2, 4, 0xff] {
        let mut b = o.encode().unwrap();
        b[0] = v;
        assert!(Offer::decode(&b).is_err(), "version {v}");
    }
    // a version-1 offer (no Oblivious HTTP route) is refused
    let mut v1 = vec![1u8];
    v1.extend_from_slice(&o.encode().unwrap()[1..73]);
    v1.push(21);
    v1.extend_from_slice(b"https://relay.example");
    v1.push(11);
    v1.extend_from_slice(b"Example App");
    assert!(Offer::decode(&v1).is_err());

    // non-canonical base64: change the unused low bits of the last character
    let last = text.chars().last().unwrap();
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let idx = alphabet.find(last).unwrap();
    let alt = alphabet.chars().nth(idx ^ 1).unwrap();
    let tweaked = format!("{}{}", &text[..text.len() - 1], alt);
    assert_eq!(o.encode().unwrap().len() % 3, 1, "fixture must leave unused base64 bits");
    assert!(Offer::from_text(&tweaked).is_err(), "non-canonical trailing bits accepted");
}

#[test]
fn offer_relay_must_be_https() {
    for bad in [
        "http://relay.example",
        "ftp://x",
        "https://",
        "relay.example",
        "https://a b",
        "https:///path",
        "https://:443",
        "https://:443/x",
        "https://?q",
        "https://#f",
        "https://user@relay.example",
        "https://relay.example:",
        "https://relay.example:0",
        "https://relay.example:65536",
        "https://relay.example:80a",
        "https://[::1",
        "https://[]",
        "https://[::1]x",
        "https://a:b:c",
        "https://relay.example\\@evil",
        "https://relay.example\u{7f}",
    ] {
        let mut o = offer();
        o.relay = bad.into();
        let r = o.encode();
        if cfg!(feature = "dev-relay") && bad == "http://relay.example" {
            assert!(r.is_ok());
        } else {
            assert!(r.is_err(), "{bad} accepted");
        }
    }
    let with_path = [
        "https://relay.example/path",
        "https://relay.example:65535/a/b",
        "https://10.0.0.2:8787/",
        "https://r.example:8443/p?q=1",
        "https://relay.example?x=1",
        "https://relay.example/#f",
        "https://relay.example/a@b",
        "https://relay.example/",
    ];
    let origins = [
        "https://relay.example",
        "https://relay.example:8443",
        "https://[::1]:8787",
        "https://[2001:db8::1]",
        "https://10.0.0.2:8787",
    ];
    // the directory is an origin (§2): a path, query, fragment or lone `/`
    // is refused there, and every origin passes
    for bad in with_path {
        let mut o = offer();
        o.relay = bad.into();
        assert_eq!(o.encode().err(), Some(zeconnect::Error::Malformed("relay must be an origin")), "{bad}");
    }
    for good in origins {
        let mut o = offer();
        o.relay = good.into();
        assert!(o.encode().is_ok(), "{good} refused");
        let (back, _) = Offer::from_text(&o.to_text().unwrap()).unwrap();
        assert_eq!(back.relay, good);
    }
    // the OHTTP relay is a full URL: the same forms pass there
    for good in with_path.iter().chain(origins.iter()) {
        let mut o = offer();
        o.ohttp_relay = (*good).into();
        assert!(o.encode().is_ok(), "{good} refused as ohttp_relay");
        let (back, _) = Offer::from_text(&o.to_text().unwrap()).unwrap();
        assert_eq!(back.ohttp_relay, *good);
    }
    // decode refuses a directory with a path
    let mut o = offer();
    o.ohttp_relay = "https://ohttp.example/x".into();
    let mut b = o.encode().unwrap();
    let at = b.windows(22).position(|w| w == b"https://ohttp.example/").unwrap();
    let relay_at = b.windows(21).position(|w| w == b"https://relay.example").unwrap();
    assert!(relay_at < at);
    b[relay_at + 20] = b'/';
    assert_eq!(Offer::decode(&b).err(), Some(zeconnect::Error::Malformed("relay must be an origin")));
    // decode refuses what encode refuses
    // decode refuses what encode refuses, in either URL field
    for at in [74, 74 + 21 + 1] {
        let mut b = offer().encode().unwrap();
        let host = "https:///lay.example".as_bytes();
        b[at..at + host.len()].copy_from_slice(host);
        assert!(Offer::decode(&b).is_err(), "at {at}");
    }
    let (back, _) = Offer::from_text(&offer().to_text().unwrap()).unwrap();
    assert_eq!(back.route().ohttp_relay, "https://ohttp.example");
    assert_eq!(back.route().keys_hash, [5; 32]);
}

#[test]
fn offer_ohttp_relay_follows_the_relay_rule() {
    for bad in ["http://ohttp.example", "ohttp.example", "https://u@ohttp.example", "https://ohttp.example:0", ""] {
        let mut o = offer();
        o.ohttp_relay = bad.into();
        if cfg!(feature = "dev-relay") && bad == "http://ohttp.example" {
            assert!(o.encode().is_ok());
            continue;
        }
        assert!(o.encode().is_err(), "{bad} accepted");
    }
    let mut o = offer();
    o.ohttp_relay = "https://relay.provider.example/zeconnect/gw".into();
    assert!(o.encode().is_ok());
}

/// The offer's bytes with `relay` and `ohttp_relay` as given, unchecked.
fn offer_bytes_with(relay: &str, ohttp_relay: &str) -> Vec<u8> {
    let o = offer();
    let mut b = vec![0x03];
    b.extend_from_slice(&o.psk);
    b.extend_from_slice(&o.commit);
    b.extend_from_slice(&o.expiry.to_be_bytes());
    for s in [relay, ohttp_relay] {
        b.push(s.len() as u8);
        b.extend_from_slice(s.as_bytes());
    }
    b.extend_from_slice(&o.keys_hash);
    b.push(o.app_name.len() as u8);
    b.extend_from_slice(o.app_name.as_bytes());
    b
}

/// tests/vectors/offer-urls.json (also read by diff/connect_ref.py): each
/// URL gets its verdict as `relay` and as `ohttp_relay`, through encode and
/// decode. http is taken only by a dev-relay build.
#[test]
fn offer_url_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/offer-urls.json")).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 46);
    for c in cases {
        let url = c["url"].as_str().unwrap();
        let why = c["why"].as_str().unwrap();
        let dev_http = cfg!(feature = "dev-relay") && url == "http://relay.example";
        let (want_relay, want_ohttp) = if dev_http {
            (true, true)
        } else {
            (c["relay"].as_bool().unwrap(), c["ohttp_relay"].as_bool().unwrap())
        };
        let mut o = offer();
        o.relay = url.into();
        assert_eq!(o.encode().is_ok(), want_relay, "relay {url:?}: {why}");
        assert_eq!(Offer::decode(&offer_bytes_with(url, "https://ohttp.example")).is_ok(), want_relay, "decode relay {url:?}");
        let mut o = offer();
        o.ohttp_relay = url.into();
        assert_eq!(o.encode().is_ok(), want_ohttp, "ohttp_relay {url:?}: {why}");
        assert_eq!(Offer::decode(&offer_bytes_with("https://relay.example", url)).is_ok(), want_ohttp, "decode ohttp_relay {url:?}");
    }
}

#[test]
fn offer_debug_hides_the_psk() {
    let o = offer();
    let shown = format!("{o:?}");
    assert!(shown.contains("<redacted>"));
    assert!(!shown.contains("7, 7, 7"), "{shown}");
    assert!(shown.contains("relay.example"));
}

/// §6.1: wallet_name and app_name are 1..=64 bytes, in encode and decode
/// (diff/run.sh holds the Python side to the same bound).
#[test]
fn hello_names_are_1_to_64_bytes() {
    let w = WalletHello { wallet_name: "W".into(), network: Network::Test, caps: 0, max_payments: 0 };
    let a = AppHello { app_name: "A".into(), max_zat: 1, return_link: None };
    let raw = |name: &str, tail: &[u8]| {
        let mut b = (name.len() as u16).to_be_bytes().to_vec();
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(tail);
        b
    };
    for (name, ok) in [("", false), ("a", true), (&*"a".repeat(64), true), (&*"a".repeat(65), false), (&*"é".repeat(32), true), (&*format!("{}é", "a".repeat(63)), false)] {
        let wh = WalletHello { wallet_name: name.into(), ..w.clone() };
        assert_eq!(wh.encode().is_ok(), ok, "wallet_name of {} bytes", name.len());
        assert_eq!(WalletHello::decode(&raw(name, &[1, 0, 0, 0, 0])).is_ok(), ok, "decode wallet_name {}", name.len());
        let ah = AppHello { app_name: name.into(), ..a.clone() };
        assert_eq!(ah.encode().is_ok(), ok, "app_name of {} bytes", name.len());
        assert_eq!(AppHello::decode(&raw(name, &1u64.to_be_bytes()), 0).is_ok(), ok, "decode app_name {}", name.len());
    }
}

#[test]
fn hellos() {
    let w = WalletHello {
        wallet_name: "Example Wallet".into(),
        network: Network::Main,
        caps: CAP_MULTI_RECIPIENT | CAP_NU63,
        max_payments: 0,
    };
    assert_eq!(WalletHello::decode(&w.encode().unwrap()).unwrap(), w);
    let mut b = w.encode().unwrap();
    *b.last_mut().unwrap() |= 0x04; // queries
    assert!(WalletHello::decode(&b).unwrap().queries());
    *b.last_mut().unwrap() |= 0x10; // swaps
    assert!(WalletHello::decode(&b).unwrap().swaps());
    *b.last_mut().unwrap() |= 0x20; // handoffReturn
    assert!(WalletHello::decode(&b).unwrap().handoff_return());
    *b.last_mut().unwrap() |= 0x40; // access (ACCESS §1)
    assert!(WalletHello::decode(&b).unwrap().access());
    *b.last_mut().unwrap() |= 0x80; // viewOnly (ACCESS §3)
    assert!(WalletHello::decode(&b).unwrap().view_only());
    let n = b.len();
    b[n - 2] |= 0x01; // bit 8: unknown capability bit
    assert_eq!(WalletHello::decode(&b).err(), Some(Error::Malformed("caps")));
    assert_eq!(WalletHello { caps: 1 << 8, ..w.clone() }.encode().err(), Some(Error::Malformed("caps")));
    assert_eq!(WalletHello { caps: 1 << 31, ..w.clone() }.encode().err(), Some(Error::Malformed("caps")));
    let mut b = w.encode().unwrap();
    let net_at = b.len() - 5;
    for (v, n) in [(0u8, Network::Main), (1, Network::Test), (2, Network::Regtest)] {
        b[net_at] = v;
        assert_eq!(WalletHello::decode(&b).unwrap().network, n);
        assert_eq!(WalletHello { network: n, ..w.clone() }.encode().unwrap()[net_at], v);
    }
    for v in [3u8, 0xFF] {
        b[net_at] = v; // unknown network
        assert_eq!(WalletHello::decode(&b).err(), Some(Error::Malformed("network")));
    }

    let a = AppHello { app_name: "Example App".into(), max_zat: MAX_MONEY_ZAT, return_link: None };
    assert_eq!(AppHello::decode(&a.encode().unwrap(), 0).unwrap(), a);
    assert!(AppHello { max_zat: MAX_MONEY_ZAT + 1, ..a.clone() }.encode().is_err());
    // ACCESS §3: max_zat 0 is a view-only hello, taken only by a viewOnly wallet
    let view = AppHello { max_zat: 0, ..a.clone() }.encode().unwrap();
    assert_eq!(AppHello::decode(&view, 0), Err(Error::Amount("max_zat")));
    assert_eq!(AppHello::decode(&view, CAP_HANDOFF_RETURN | CAP_ACCESS), Err(Error::Amount("max_zat")));
    assert_eq!(AppHello::decode(&view, CAP_VIEW_ONLY).unwrap().max_zat, 0);
    assert_eq!(AppHello::decode(&a.encode().unwrap(), CAP_VIEW_ONLY).unwrap(), a);
    let mut b = a.encode().unwrap();
    let n = b.len();
    b[n - 8..].copy_from_slice(&(MAX_MONEY_ZAT + 1).to_be_bytes());
    assert!(AppHello::decode(&b, 0).is_err());
}

#[test]
fn results() {
    let ok = PaymentResult { request_id: [1; 16], status: ResultStatus::Broadcast, txid: [2; 32], reason: String::new() };
    assert_eq!(PaymentResult::decode(&ok.encode().unwrap()).unwrap(), ok);
    assert_eq!(ok.encode().unwrap()[16], 0);
    assert!(PaymentResult { txid: [0; 32], ..ok.clone() }.encode().is_err());
    assert!(PaymentResult { reason: "x".into(), ..ok.clone() }.encode().is_err());
    // every status round-trips with its wire byte; nothing built means no txid
    for (status, byte) in [(ResultStatus::Declined, 1u8), (ResultStatus::NotBuilt, 2), (ResultStatus::BuiltUnsent, 3)] {
        let r = PaymentResult { status, txid: [0; 32], reason: "why".into(), ..ok.clone() };
        let b = r.encode().unwrap();
        assert_eq!(b[16], byte, "{status:?}");
        assert_eq!(PaymentResult::decode(&b).unwrap(), r, "{status:?}");
        let empty = PaymentResult { reason: String::new(), ..r.clone() };
        assert_eq!(PaymentResult::decode(&empty.encode().unwrap()).unwrap(), empty, "{status:?}");
    }
    for status in [ResultStatus::Declined, ResultStatus::NotBuilt] {
        let r = PaymentResult { status, txid: [2; 32], reason: String::new(), ..ok.clone() };
        assert!(r.encode().is_err(), "{status:?} with a txid");
        // and on the wire: a broadcast body relabelled
        let mut b = ok.encode().unwrap();
        b[16] = if status == ResultStatus::Declined { 1 } else { 2 };
        assert!(PaymentResult::decode(&b).is_err(), "{status:?} with a txid on the wire");
    }
    // built and not sent carries the txid when the wallet knows it
    let unsent = PaymentResult { status: ResultStatus::BuiltUnsent, txid: [2; 32], reason: "offline".into(), ..ok.clone() };
    assert_eq!(PaymentResult::decode(&unsent.encode().unwrap()).unwrap(), unsent);
    let mut b = ok.encode().unwrap();
    b[16] = 3;
    assert_eq!(PaymentResult::decode(&b).unwrap().status, ResultStatus::BuiltUnsent);
    // unknown statuses
    for v in [4u8, 5, 128, 255] {
        let mut b = unsent.encode().unwrap();
        b[16] = v;
        assert!(matches!(PaymentResult::decode(&b), Err(Error::Malformed("status"))), "status {v}");
    }
    // decode re-checks invariants: broadcast with zero txid on the wire
    let mut b = ok.encode().unwrap();
    b[17..49].fill(0);
    assert!(PaymentResult::decode(&b).is_err());
}

fn rsa(state: RequestState, txid: u8, height: u32) -> RequestStatusAnswer {
    RequestStatusAnswer { query_id: [1; 16], request_id: [2; 16], state, txid: [txid; 32], height }
}

/// §6.4: txid and height rules per state, checked on encode and on decode.
#[test]
fn request_status_answers() {
    use RequestState as S;
    let ok = [
        rsa(S::Broadcast, 3, 0),
        rsa(S::Declined, 0, 0),
        rsa(S::NotBuilt, 0, 0),
        rsa(S::BuiltUnsent, 3, 0),
        rsa(S::BuiltUnsent, 0, 0),
        rsa(S::Mined, 3, 1),
        rsa(S::Expired, 3, 0),
        rsa(S::Unknown, 0, 0),
    ];
    for (a, byte) in ok.iter().zip([0u8, 1, 2, 3, 3, 4, 5, 6]) {
        let b = a.encode().unwrap();
        assert_eq!(b.len(), 16 + 16 + 1 + 32 + 4);
        assert_eq!(b[32], byte, "{a:?}");
        assert_eq!(RequestStatusAnswer::decode(&b).unwrap(), *a);
    }
    let bad = [
        (rsa(S::Broadcast, 0, 0), "request state needs a txid"),
        (rsa(S::Mined, 0, 5), "request state needs a txid"),
        (rsa(S::Expired, 0, 0), "request state needs a txid"),
        (rsa(S::Declined, 3, 0), "txid on a request state where nothing was built"),
        (rsa(S::NotBuilt, 3, 0), "txid on a request state where nothing was built"),
        (rsa(S::Unknown, 3, 0), "txid on a request state where nothing was built"),
        (rsa(S::Mined, 3, 0), "mined needs a height"),
        (rsa(S::Broadcast, 3, 7), "height on a state that is not mined"),
        (rsa(S::BuiltUnsent, 0, 7), "height on a state that is not mined"),
    ];
    for (a, why) in bad {
        assert_eq!(a.encode().err(), Some(Error::Malformed(why)), "{a:?}");
    }
    // the same refusals on the wire: relabel a valid body
    let mined = rsa(S::Mined, 3, 9).encode().unwrap();
    for (state, why) in [(0u8, "height on a state that is not mined"), (1, "txid on a request state where nothing was built"), (6, "txid on a request state where nothing was built")] {
        let mut b = mined.clone();
        b[32] = state;
        assert_eq!(RequestStatusAnswer::decode(&b).err(), Some(Error::Malformed(why)), "state {state}");
    }
    for v in [7u8, 128, 255] {
        let mut b = mined.clone();
        b[32] = v;
        assert_eq!(RequestStatusAnswer::decode(&b).err(), Some(Error::Malformed("request state")), "state {v}");
    }
    let mut b = mined.clone();
    b.push(0);
    assert!(RequestStatusAnswer::decode(&b).is_err(), "trailing byte");
    assert!(RequestStatusAnswer::decode(&mined[..mined.len() - 1]).is_err(), "truncated");
    let q = RequestStatusQuery { query_id: [4; 16], request_id: [5; 16] };
    assert_eq!(RequestStatusQuery::decode(&q.encode()).unwrap(), q);
    assert!(RequestStatusQuery::decode(&q.encode()[..31]).is_err());
}

fn txids(n: usize) -> Vec<[u8; 32]> {
    (0..n).map(|i| { let mut t = [0xA0; 32]; t[..2].copy_from_slice(&(i as u16).to_be_bytes()); t }).collect()
}

fn entry(txid: [u8; 32], state: TxState, height: u32, received_zat: u64) -> TxStatus {
    TxStatus { txid, state, height, received_zat }
}

/// §6.5: the 90-txid bound is what fits one frame, on both sides.
#[test]
fn tx_status_count_bound_fits_one_frame() {
    assert_eq!(MAX_BODY, 4077);
    let full = TxStatusAnswer {
        query_id: [1; 16],
        entries: txids(MAX_QUERY_TXIDS).into_iter().map(|t| entry(t, TxState::Mined, u32::MAX, MAX_MONEY_ZAT)).collect(),
    };
    let b = full.encode().unwrap();
    assert_eq!(b.len(), 16 + 2 + 45 * 90);
    assert!(b.len() <= MAX_BODY);
    const { assert!(16 + 2 + 45 * 91 > MAX_BODY, "91 entries would not fit") };
    assert_eq!(TxStatusAnswer::decode(&b).unwrap(), full);
    let over = TxStatusAnswer { entries: txids(91).into_iter().map(|t| entry(t, TxState::Absent, 0, 0)).collect(), ..full.clone() };
    assert_eq!(over.encode().err(), Some(Error::Malformed("txid count")));
    // a 91-entry answer on the wire: count 91 and one more entry
    let mut b91 = b.clone();
    b91[16..18].copy_from_slice(&91u16.to_be_bytes());
    b91.extend_from_slice(&b[b.len() - 45..]);
    assert_eq!(TxStatusAnswer::decode(&b91).err(), Some(Error::Malformed("txid count")));

    let q = TxStatusQuery { query_id: [2; 16], txids: txids(MAX_QUERY_TXIDS) };
    let qb = q.encode().unwrap();
    assert_eq!(qb.len(), 16 + 2 + 32 * 90);
    assert_eq!(TxStatusQuery::decode(&qb).unwrap(), q);
    assert_eq!(TxStatusQuery { txids: txids(91), ..q.clone() }.encode().err(), Some(Error::Malformed("txid count")));
    assert_eq!(TxStatusQuery { txids: vec![], ..q.clone() }.encode().err(), Some(Error::Malformed("txid count")));
    let mut q91 = qb.clone();
    q91[16..18].copy_from_slice(&91u16.to_be_bytes());
    q91.extend_from_slice(&[0xEE; 32]);
    assert_eq!(TxStatusQuery::decode(&q91).err(), Some(Error::Malformed("txid count")));
    let mut q0 = qb[..18].to_vec();
    q0[16..18].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(TxStatusQuery::decode(&q0).err(), Some(Error::Malformed("txid count")));
    let mut dup = txids(3);
    dup[2] = dup[0];
    assert_eq!(TxStatusQuery { txids: dup, ..q.clone() }.encode().err(), Some(Error::Malformed("duplicate txid")));
    let mut zero = txids(3);
    zero[1] = [0; 32];
    assert_eq!(TxStatusQuery { txids: zero, ..q }.encode().err(), Some(Error::Malformed("all-zero txid")));
}

/// §6.5: per-entry rules.
#[test]
fn tx_status_entries() {
    let t = txids(1)[0];
    let one = |e: TxStatus| TxStatusAnswer { query_id: [1; 16], entries: vec![e] };
    for e in [
        entry(t, TxState::Mined, 1, 0),
        entry(t, TxState::Mined, 2_500_000, 150_000),
        entry(t, TxState::Waiting, 0, 7),
        entry(t, TxState::Expired, 0, 7),
        entry(t, TxState::Absent, 0, 0),
        entry(t, TxState::Unread, 0, 0),
    ] {
        let a = one(e);
        assert_eq!(TxStatusAnswer::decode(&a.encode().unwrap()).unwrap(), a);
    }
    for (e, err) in [
        (entry(t, TxState::Mined, 0, 0), Error::Malformed("mined needs a height")),
        (entry(t, TxState::Waiting, 5, 0), Error::Malformed("height on a state that is not mined")),
        (entry(t, TxState::Absent, 0, 1), Error::Malformed("received on a transaction the wallet does not hold")),
        (entry(t, TxState::Unread, 0, 1), Error::Malformed("received on a transaction the wallet does not hold")),
        (entry(t, TxState::Mined, 1, MAX_MONEY_ZAT + 1), Error::Amount("received above 21M ZEC")),
        (entry([0; 32], TxState::Absent, 0, 0), Error::Malformed("all-zero txid")),
    ] {
        assert_eq!(one(e.clone()).encode().err(), Some(err), "{e:?}");
    }
    // on the wire: an absent entry relabelled as unread keeps its zero received; a held one does not
    let held = one(entry(t, TxState::Waiting, 0, 9)).encode().unwrap();
    let state_at = 18 + 32;
    for (v, err) in [
        (3u8, Error::Malformed("received on a transaction the wallet does not hold")),
        (4, Error::Malformed("received on a transaction the wallet does not hold")),
        (0, Error::Malformed("mined needs a height")),
        (5, Error::Malformed("tx state")),
        (255, Error::Malformed("tx state")),
    ] {
        let mut b = held.clone();
        b[state_at] = v;
        assert_eq!(TxStatusAnswer::decode(&b).err(), Some(err), "state {v}");
    }
}

/// §6.1 `max_payments`: a u16 after `caps`, present exactly when bit 3 is
/// set, only with `multiRecipient`, at least 2. A hello without bit 3 has
/// the layout it always had.
#[test]
fn wallet_hello_max_payments() {
    let old = WalletHello { wallet_name: "Example Wallet".into(), network: Network::Test, caps: CAP_MULTI_RECIPIENT, max_payments: 0 };
    let old_bytes = old.encode().unwrap();
    // layout without bit 3: str16 name, network, caps, nothing after
    assert_eq!(old_bytes, [&[0u8, 14][..], b"Example Wallet", &[1], &1u32.to_be_bytes()].concat());
    assert_eq!(WalletHello::decode(&old_bytes).unwrap().max_payments(), 0);

    let w = WalletHello { caps: CAP_MULTI_RECIPIENT | CAP_MAX_PAYMENTS, max_payments: 40, ..old.clone() };
    let b = w.encode().unwrap();
    assert_eq!(b, [&old_bytes[..old_bytes.len() - 4], &(1u32 | 8).to_be_bytes(), &40u16.to_be_bytes()].concat());
    assert_eq!(WalletHello::decode(&b).unwrap(), w);
    // honest boundaries: 2 and u16::MAX
    for m in [2u16, u16::MAX] {
        let h = WalletHello { max_payments: m, ..w.clone() };
        assert_eq!(WalletHello::decode(&h.encode().unwrap()).unwrap().max_payments(), m);
    }

    let why = |m: &'static str| Some(Error::Malformed(m));
    let pair_rule = why("max_payments present exactly when its cap is set");
    let floor_rule = why("max_payments needs multiRecipient and a limit of at least 2");
    // encoder
    assert_eq!(WalletHello { max_payments: 0, ..w.clone() }.encode().err(), pair_rule);
    assert_eq!(WalletHello { caps: CAP_MULTI_RECIPIENT, ..w.clone() }.encode().err(), pair_rule);
    assert_eq!(WalletHello { max_payments: 1, ..w.clone() }.encode().err(), floor_rule);
    assert_eq!(WalletHello { caps: CAP_MAX_PAYMENTS, ..w.clone() }.encode().err(), floor_rule);
    // decoder: bit 3 with the field missing, a trailing field without bit 3,
    // a limit of 0 or 1, bit 3 without multiRecipient
    assert_eq!(WalletHello::decode(&b[..b.len() - 2]).err(), Some(Error::Malformed("truncated")));
    assert_eq!(WalletHello::decode(&[&old_bytes[..], &40u16.to_be_bytes()].concat()).err(), Some(Error::Malformed("trailing bytes")));
    for (m, e) in [(0u16, &pair_rule), (1, &floor_rule)] {
        let bad = [&b[..b.len() - 2], &m.to_be_bytes()].concat();
        assert_eq!(&WalletHello::decode(&bad).err(), e, "limit {m}");
    }
    let mut no_multi = b.clone();
    let caps_at = no_multi.len() - 3;
    no_multi[caps_at] = 8;
    assert_eq!(WalletHello::decode(&no_multi).err(), floor_rule);
}

#[test]
fn offer_truncated_or_longest() {
    let b = offer().encode().unwrap();
    for cut in [1, 7, 32, 33] {
        assert!(Offer::decode(&b[..b.len() - cut]).is_err(), "cut {cut}");
    }
    let mut o = offer();
    o.relay = format!("https://{}", "r".repeat(192));
    o.ohttp_relay = format!("https://{}", "o".repeat(192));
    o.app_name = "a".repeat(200);
    let bytes = o.encode().unwrap();
    // 1 + 32 + 32 + 8 + 3 * (1 + 200) + 32: the buffer was sized for it exactly.
    assert_eq!(bytes.len(), 708);
    assert_eq!(bytes.capacity(), 708);
    let (back, _) = Offer::from_text(&o.to_text().unwrap()).unwrap();
    assert_eq!(back, o);
    o.app_name.push('a');
    assert!(o.encode().is_err());
}
