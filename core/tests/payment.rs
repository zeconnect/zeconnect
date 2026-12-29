//! Address and multi-recipient rules (docs/CONNECT.md §6.2).

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

use zeconnect::Error;
use zeconnect::messages::{MAX_MONEY_ZAT, Network};
use zeconnect::payment::*;
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;

fn ua(net: NetworkType, rs: Vec<Receiver>) -> String {
    let items = rs.into_iter().map(Uitem::Data).collect();
    unified::Address::try_from_items(Revision::R0, items).unwrap().encode(&net)
}
/// A revision 2 UA: `tu` when it holds a transparent or unrecognised receiver.
fn ua_r2(net: NetworkType, rs: Vec<Receiver>) -> String {
    let items = rs.into_iter().map(Uitem::Data).collect();
    unified::Address::try_from_items(Revision::R2, items).unwrap().encode(&net)
}
fn sapling(net: NetworkType, b: u8) -> String {
    ZcashAddress::from_sapling(net, [b; 43]).encode()
}
/// A UA with Orchard and Sapling receivers: payable, through its Orchard receiver.
fn both(net: NetworkType, b: u8) -> String {
    ua(net, vec![Receiver::Orchard([b; 43]), Receiver::Sapling([b; 43])])
}
const T: NetworkType = NetworkType::Test;

#[test]
fn orchard_receivers_accepted() {
    for a in [
        both(T, 1),
        ua(T, vec![Receiver::Orchard([2; 43])]),
        ua(T, vec![Receiver::Orchard([3; 43]), Receiver::P2pkh([4; 20])]),
        ua(T, vec![Receiver::Orchard([5; 43]), Receiver::Unknown { typecode: 0x30, data: vec![1; 10] }]),
    ] {
        assert!(check_payee(&a, Network::Test, true, false).is_ok(), "{a}");
    }
}

#[test]
fn non_shielded_refused_by_typecode() {
    let cases = [
        ua_r2(T, vec![Receiver::P2pkh([4; 20]), Receiver::Unknown { typecode: 0x30, data: vec![1; 10] }]),
        ua_r2(T, vec![Receiver::P2sh([6; 20]), Receiver::Unknown { typecode: 0x31, data: vec![2; 8] }]),
        ZcashAddress::from_transparent_p2pkh(T, [7; 20]).encode(),
        ZcashAddress::from_transparent_p2sh(T, [8; 20]).encode(),
        ZcashAddress::from_tex(T, [9; 20]).encode(),
        "not-an-address".to_string(),
        String::new(),
        // ZIP 219: no value enters the Sapling pool from NU8
        sapling(T, 1),
        ua(T, vec![Receiver::Sapling([3; 43])]),
        ua(T, vec![Receiver::Sapling([3; 43]), Receiver::P2pkh([4; 20])]),
        ua(T, vec![Receiver::Sapling([3; 43]), Receiver::Unknown { typecode: 0x30, data: vec![1; 10] }]),
    ];
    for a in cases {
        assert_eq!(check_payee(&a, Network::Test, true, false).err(), Some(Error::NotShielded), "{a}");
    }
}

#[test]
fn network_must_match() {
    assert_eq!(check_payee(&both(NetworkType::Main, 1), Network::Test, true, false).err(), Some(Error::WrongNetwork));
    let main_ua = ua(NetworkType::Main, vec![Receiver::Orchard([2; 43])]);
    assert_eq!(check_payee(&main_ua, Network::Test, true, false).err(), Some(Error::WrongNetwork));
    assert!(check_payee(&main_ua, Network::Main, true, false).is_ok());
    assert!(check_payee(&both(NetworkType::Main, 1), Network::Main, true, false).is_ok());
    // Sapling-only on its own network is refused by rule 1, not rule 2
    for a in [sapling(NetworkType::Main, 1), ua(NetworkType::Main, vec![Receiver::Sapling([3; 43]), Receiver::P2pkh([4; 20])])] {
        assert_eq!(check_payee(&a, Network::Main, true, false).err(), Some(Error::NotShielded), "{a}");
        assert_eq!(check_payee(&a, Network::Test, true, false).err(), Some(Error::WrongNetwork), "{a}");
    }
}

fn spec(a: String, z: u64) -> PaymentSpec {
    PaymentSpec { address: a, amount_zat: z, label: None, transparent: false }
}

#[test]
fn single_and_multi_recipient() {
    let a = ua(T, vec![Receiver::Orchard([2; 43])]);
    let b = both(T, 1);
    let one = build_request(&[spec(a.clone(), 150_000)], Network::Test, 1_000_000, false, true, 0).unwrap();
    assert_eq!(check_request(&one, Network::Test, 1_000_000, false, true, 0).unwrap().len(), 1);

    let two = [spec(a.clone(), 150_000), spec(b.clone(), 250_000)];
    assert_eq!(build_request(&two, Network::Test, 1_000_000, false, true, 0).err(), Some(Error::MultiRecipientUnsupported));
    let uri = build_request(&two, Network::Test, 1_000_000, true, true, 0).unwrap();
    let got = check_request(&uri, Network::Test, 1_000_000, true, true, 0).unwrap();
    assert_eq!(got, vec![
        CheckedPayment { address: a.clone(), amount_zat: 150_000, label: None, memo: None, message: None, transparent: false },
        CheckedPayment { address: b.clone(), amount_zat: 250_000, label: None, memo: None, message: None, transparent: false },
    ]);
    // the receiver refuses the same combined URI when it did not declare support
    assert_eq!(check_request(&uri, Network::Test, 1_000_000, false, true, 0).err(), Some(Error::MultiRecipientUnsupported));
    // the QR fallback cannot carry it
    assert!(single_payee_uri(&spec(a, 1), Network::Test).is_ok());
}

#[test]
fn every_payee_is_checked_not_only_the_first() {
    let a = ua(T, vec![Receiver::Orchard([2; 43])]);
    let t = ZcashAddress::from_transparent_p2pkh(T, [7; 20]).encode();
    let uri = format!("zcash:?address={a}&amount=0.001&address.1={t}&amount.1=0.002");
    let got = check_request(&uri, Network::Test, MAX_MONEY_ZAT, true, true, 0).unwrap();
    assert_eq!(got.iter().map(|p| p.transparent).collect::<Vec<_>>(), [false, true]);
    for s in [ZcashAddress::from_tex(T, [9; 20]).encode(), sapling(T, 3), ua(T, vec![Receiver::Sapling([3; 43]), Receiver::P2pkh([4; 20])])] {
        let uri = format!("zcash:?address={a}&amount=0.001&address.1={s}&amount.1=0.002");
        assert_eq!(check_request(&uri, Network::Test, MAX_MONEY_ZAT, true, true, 0).err(), Some(Error::NotShielded), "{uri}");
    }
    let uri_ok = format!("zcash:?address={a}&amount=0.001&address.1={}&amount.1=0.002", both(T, 3));
    assert_eq!(check_request(&uri_ok, Network::Test, MAX_MONEY_ZAT, true, true, 0).unwrap().len(), 2);
}

#[test]
fn amount_bounds() {
    let a = ua(T, vec![Receiver::Orchard([2; 43])]);
    let b = both(T, 1);
    let max = 400_000;
    assert!(build_request(&[spec(a.clone(), 150_000), spec(b.clone(), 250_000)], Network::Test, max, true, true, 0).is_ok());
    assert_eq!(
        build_request(&[spec(a.clone(), 150_001), spec(b.clone(), 250_000)], Network::Test, max, true, true, 0).err(),
        Some(Error::Amount("total above limit"))
    );
    assert_eq!(build_request(&[spec(a.clone(), 0)], Network::Test, max, false, true, 0).err(), Some(Error::Amount("zero amount")));
    assert!(build_request(&[spec(a.clone(), MAX_MONEY_ZAT + 1)], Network::Test, MAX_MONEY_ZAT, false, true, 0).is_err());
    // URI without an amount
    assert_eq!(check_request(&format!("zcash:{a}"), Network::Test, max, false, true, 0).err(), Some(Error::Amount("missing amount")));
    // sum above 21M ZEC even with a permissive limit
    let uri = format!("zcash:?address={a}&amount=20000000&address.1={b}&amount.1=2000000");
    assert!(check_request(&uri, Network::Test, u64::MAX, true, true, 0).is_err());
    assert!(build_request(&[], Network::Test, max, true, true, 0).is_err());
}

#[test]
fn uri_length_bound() {
    let a = ua(T, vec![Receiver::Orchard([2; 43])]);
    let mut uri = format!("zcash:{a}?amount=0.001&message=");
    let pad = MAX_URI_LEN - uri.len();
    uri.push_str(&"x".repeat(pad));
    assert_eq!(uri.len(), MAX_URI_LEN);
    assert!(check_request(&uri, Network::Test, MAX_MONEY_ZAT, false, true, 0).is_ok());
    uri.push('x');
    assert_eq!(check_request(&uri, Network::Test, MAX_MONEY_ZAT, false, true, 0).err(), Some(Error::TooLarge));
}

/// §6.2 rule 7 (ZIP 326): an Orchard receiver goes only to a wallet that
/// set `nu63`.
#[test]
fn orchard_receiver_needs_nu63() {
    let orchard = ua(T, vec![Receiver::Orchard([2; 43])]);
    let both = both(T, 3);
    let orchard_t = ua(T, vec![Receiver::Orchard([5; 43]), Receiver::P2pkh([6; 20])]);
    let sap = sapling(T, 1);
    let sap_ua = ua(T, vec![Receiver::Sapling([7; 43]), Receiver::P2pkh([8; 20])]);
    let max = MAX_MONEY_ZAT;
    let e = Some(Error::OrchardNeedsNu63);

    // refused: Orchard-only, Orchard+Sapling, Orchard+transparent, on both sides
    for a in [&orchard, &both, &orchard_t] {
        assert_eq!(build_request(&[spec(a.clone(), 1000)], Network::Test, max, false, false, 0).err(), e, "{a}");
        let uri = format!("zcash:{a}?amount=0.001");
        assert_eq!(check_request(&uri, Network::Test, max, false, false, 0).err(), e, "{a}");
        // the same address passes for a nu63 wallet
        assert!(build_request(&[spec(a.clone(), 1000)], Network::Test, max, false, true, 0).is_ok(), "{a}");
        assert_eq!(check_request(&uri, Network::Test, max, false, true, 0).unwrap().len(), 1);
    }
    // variant: two payees, the second Orchard+Sapling
    let two = [spec(orchard.clone(), 1000), spec(both.clone(), 2000)];
    assert_eq!(build_request(&two, Network::Test, max, true, false, 0).err(), e);
    let uri2 = format!("zcash:?address={orchard}&amount=0.001&address.1={both}&amount.1=0.002");
    assert_eq!(check_request(&uri2, Network::Test, max, true, false, 0).err(), e);
    assert_eq!(check_request(&uri2, Network::Test, max, true, true, 0).unwrap().len(), 2);
    // rule 1 decides first: Sapling-only payees are NotShielded with or without nu63
    for nu63 in [false, true] {
        for a in [&sap, &sap_ua] {
            assert_eq!(build_request(&[spec(a.clone(), 1000)], Network::Test, max, false, nu63, 0).err(), Some(Error::NotShielded), "{a}");
            let uri = format!("zcash:{a}?amount=0.001");
            assert_eq!(check_request(&uri, Network::Test, max, false, nu63, 0).err(), Some(Error::NotShielded), "{a}");
        }
    }
    // other rules still decide first: transparent and wrong network keep their errors
    let tr = ZcashAddress::from_transparent_p2pkh(T, [7; 20]).encode();
    assert_eq!(build_request(&[spec(tr, 1)], Network::Test, max, false, false, 0).err(), Some(Error::NotShielded));
    let main_o = ua(NetworkType::Main, vec![Receiver::Orchard([2; 43])]);
    assert_eq!(build_request(&[spec(main_o, 1)], Network::Test, max, false, false, 0).err(), Some(Error::WrongNetwork));
    // the unpaired QR fallback declares no capabilities and is not subject to rule 7, but is to rule 1
    assert!(single_payee_uri(&spec(orchard, 1), Network::Test).is_ok());
    assert_eq!(single_payee_uri(&spec(sap, 1), Network::Test).err(), Some(Error::NotShielded));
}

fn labelled(a: String, z: u64, l: &str) -> PaymentSpec {
    PaymentSpec { address: a, amount_zat: z, label: Some(l.into()), transparent: false }
}

/// §6.2 rule 8: labels cross the ZIP 321 URI and are bounded and clean.
#[test]
fn labels() {
    let a = ua(T, vec![Receiver::Orchard([2; 43])]);
    let b = both(T, 1);
    let max = MAX_MONEY_ZAT;
    // honest: Unicode, URI-reserved characters, and exactly 96 bytes
    let at96 = "é".repeat(48);
    assert_eq!(at96.len(), MAX_LABEL_LEN);
    for l in ["Ana", "Zoë ✓ 東京", "a&b=c%20d+e?#", at96.as_str()] {
        let uri = build_request(&[labelled(a.clone(), 1000, l), spec(b.clone(), 2000)], Network::Test, max, true, true, 0).unwrap();
        let got = check_request(&uri, Network::Test, max, true, true, 0).unwrap();
        assert_eq!(got[0].label.as_deref(), Some(l), "{uri}");
        assert_eq!(got[1].label, None);
    }
    // refused: length and control characters, on the building side
    let refusals = [
        (String::new(), "length"),
        ("é".repeat(48) + "x", "length"),
        ("Ana\n".into(), "control character"),
        ("A\u{0}".into(), "control character"),
        ("A\u{7F}".into(), "control character"),
        ("A\u{85}".into(), "control character"),
        ("A\u{9F}".into(), "control character"),
        ("Ana\u{202E}lin".into(), "control character"),
        ("\u{202A}x".into(), "control character"),
        ("x\u{2066}".into(), "control character"),
        ("x\u{2069}".into(), "control character"),
        ("Ana\u{2028}Amount: 0.00000007 ZEC".into(), "control character"),
        ("x\u{2029}".into(), "control character"),
        ("\u{200B}x".into(), "control character"),
        ("x\u{FEFF}".into(), "control character"),
        ("A\u{00AD}na".into(), "control character"),
        ("x\u{2060}".into(), "control character"),
        ("x\u{2064}".into(), "control character"),
        ("x\u{FFF9}".into(), "control character"),
        ("x\u{E0001}".into(), "control character"),
        ("x\u{E007F}".into(), "control character"),
        ("x\u{2065}".into(), "control character"),
        ("x\u{E0080}".into(), "control character"),
        ("Ana\u{FE0F}".into(), "control character"),
        ("\u{3164}".into(), "control character"),
        (" ".into(), "blank"),
        ("\u{2800}\u{200D}".into(), "blank"),
    ];
    for (l, why) in &refusals {
        assert_eq!(
            build_request(&[labelled(a.clone(), 1000, l)], Network::Test, max, false, true, 0).err(),
            Some(zeconnect::Error::Label(why)),
            "{l:?}"
        );
        assert_eq!(check_label(l).err(), Some(zeconnect::Error::Label(why)), "{l:?}");
    }
    // and on the receiving side, from a URI an app built by hand, at any index
    for (enc, why) in [
        ("", "length"),
        ("Ana%0A", "control character"),
        ("%E2%80%AEevil", "control character"),
        ("%C2%85", "control character"),
        ("%20", "blank"),
        ("Ana%EF%B8%8F", "control character"),
        (&"l".repeat(97)[..], "length"),
    ] {
        let uri = format!("zcash:?address={a}&amount=0.001&address.1={b}&amount.1=0.002&label.1={enc}");
        assert_eq!(check_request(&uri, Network::Test, max, true, true, 0).err(), Some(zeconnect::Error::Label(why)), "{enc}");
    }
    // honest neighbours still pass: U+200F (a bidi mark, not an override) and characters beside the barred ranges
    for l in [
        "x\u{200F}",
        "x\u{200E}",
        "x\u{061C}",
        "x\u{2070}",
        "\u{A0}nbsp",
        "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0645}", // Persian with ZWNJ
        "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} family",     // ZWJ emoji sequence
        "x\u{E1000}",
        "x\u{2027}",
    ] {
        assert!(check_label(l).is_ok(), "{l:?}");
    }
    // a ZIP 321 message is held to the same characters, at any index
    let control = Some("control character");
    for (enc, why) in [
        ("Dinner%20split", None),
        ("", None),
        ("a%E2%80%A8b", control),
        ("%E2%80%AEx", control),
        ("%E2%80%8Bx", control),
        ("%E3%85%A4", control),
        ("%20", Some("blank")),
    ] {
        for idx in ["", ".1"] {
            let uri = format!("zcash:?address={a}&amount=0.001&address.1={b}&amount.1=0.002&message{idx}={enc}");
            let r = check_request(&uri, Network::Test, max, true, true, 0);
            assert_eq!(r.err(), why.map(zeconnect::Error::Label), "{enc} at {idx:?}");
        }
    }
    // the QR fallback carries a label too
    let uri = single_payee_uri(&labelled(a.clone(), 1, "Ana"), Network::Test).unwrap();
    assert!(uri.contains("label=Ana"), "{uri}");
}

/// §6.2 rule 8 over shown-text.json: every character by itself against the
/// ranges Unicode gives, and each case as a label's characters, a name and a
/// memo.
#[test]
fn shown_text_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/shown-text.json")).unwrap();
    let ranges: Vec<(u64, u64)> = ["always_barred", "variation_selectors"]
        .iter()
        .flat_map(|k| v[k].as_array().unwrap())
        .map(|r| (r[0].as_u64().unwrap(), r[1].as_u64().unwrap()))
        .collect();
    for c in '\0'..=char::MAX {
        let barred = ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&u64::from(u32::from(c))));
        assert_eq!(check_shown_text(&format!("a{c}b")).is_err(), barred, "{:#x}", u32::from(c));
    }
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let t = c["text"].as_str().unwrap();
        let memo = memo_check(t.as_bytes());
        let got = [check_shown_text(t).is_ok(), check_shown_name(t).is_ok(), memo.is_ok()];
        let want = ["characters", "name", "memo"].map(|k| c[k].as_bool().unwrap());
        assert_eq!(got, want, "{}", c["why"]);
    }
    assert_eq!(cases.len(), 81);
}

/// §6.2 rules 1, 2 and 7 for one address, as the binding exports them.
#[test]
fn check_payee_one_address() {
    let o = ua(T, vec![Receiver::Orchard([2; 43])]);
    assert!(check_payee(&o, Network::Test, true, false).is_ok());
    assert_eq!(check_payee(&o, Network::Test, false, false).err(), Some(zeconnect::Error::OrchardNeedsNu63));
    assert!(check_payee(&both(T, 1), Network::Test, true, false).is_ok());
    assert_eq!(check_payee(&sapling(T, 1), Network::Test, true, false).err(), Some(zeconnect::Error::NotShielded));
    assert_eq!(check_payee(&sapling(T, 1), Network::Test, false, false).err(), Some(zeconnect::Error::NotShielded));
    assert_eq!(check_payee(&both(NetworkType::Main, 1), Network::Test, true, false).err(), Some(zeconnect::Error::WrongNetwork));
    let t = ZcashAddress::from_transparent_p2pkh(T, [7; 20]).encode();
    assert_eq!(check_payee(&t, Network::Test, true, false).err(), Some(zeconnect::Error::NotShielded));
    assert_eq!(check_payee(&ZcashAddress::from_tex(T, [9; 20]).encode(), Network::Test, true, false).err(), Some(zeconnect::Error::NotShielded));
}

fn p2pkh(net: NetworkType, b: u8) -> String {
    ZcashAddress::from_transparent_p2pkh(net, [b; 20]).encode()
}
fn p2sh(net: NetworkType, b: u8) -> String {
    ZcashAddress::from_transparent_p2sh(net, [b; 20]).encode()
}
fn public(a: String, z: u64) -> PaymentSpec {
    PaymentSpec { address: a, amount_zat: z, label: None, transparent: true }
}

/// §6.2 rule 1: the app sends to a transparent address only where its caller
/// allowed one; the wallet takes it, marked transparent, with or without `nu63`.
#[test]
fn transparent_payee_by_choice() {
    let max = MAX_MONEY_ZAT;
    for a in [p2pkh(T, 7), p2sh(T, 8)] {
        assert_eq!(build_request(&[spec(a.clone(), 1000)], Network::Test, max, false, true, 0).err(), Some(Error::NotShielded), "{a}");
        for nu63 in [false, true] {
            let uri = build_request(&[public(a.clone(), 1000)], Network::Test, max, false, nu63, 0).unwrap();
            let got = check_request(&uri, Network::Test, max, false, nu63, 0).unwrap();
            assert_eq!(got, [CheckedPayment { address: a.clone(), amount_zat: 1000, label: None, memo: None, message: None, transparent: true }]);
        }
        assert_eq!(single_payee_uri(&spec(a.clone(), 1), Network::Test).err(), Some(Error::NotShielded));
        assert_eq!(single_payee_uri(&public(a.clone(), 1), Network::Test).unwrap(), format!("zcash:{a}?amount=0.00000001"));
    }
    // allowed is not forced: a Unified Address with both is paid to its Orchard receiver
    let both_kinds = ua(T, vec![Receiver::Orchard([5; 43]), Receiver::P2pkh([6; 20])]);
    let uri = build_request(&[public(both_kinds, 1)], Network::Test, max, false, true, 0).unwrap();
    assert!(!check_request(&uri, Network::Test, max, false, true, 0).unwrap()[0].transparent);
    // one payee's choice does not cover the next one
    let two = [public(p2pkh(T, 7), 1), spec(p2pkh(T, 8), 1)];
    assert_eq!(build_request(&two, Network::Test, max, true, true, 0).err(), Some(Error::NotShielded));
}

/// Allowing a transparent address allows nothing else rule 1 refuses.
#[test]
fn allowing_transparent_allows_nothing_else() {
    for a in [
        ZcashAddress::from_tex(T, [9; 20]).encode(),
        ZcashAddress::from_sprout(T, [9; 64]).encode(),
        sapling(T, 1),
        ua(T, vec![Receiver::Sapling([3; 43]), Receiver::P2pkh([4; 20])]),
        ua_r2(T, vec![Receiver::P2pkh([4; 20])]),
        "tmnotanaddress".to_string(),
        String::new(),
    ] {
        assert_eq!(check_payee(&a, Network::Test, true, true).err(), Some(Error::NotShielded), "{a}");
    }
    // rule 2: mainnet's prefixes differ; regtest shares testnet's
    for (main, test) in [(p2pkh(NetworkType::Main, 7), p2pkh(T, 7)), (p2sh(NetworkType::Main, 8), p2sh(T, 8))] {
        assert!(check_payee(&main, Network::Main, false, true).unwrap().1);
        for n in [Network::Test, Network::Regtest] {
            assert_eq!(check_payee(&main, n, true, true).err(), Some(Error::WrongNetwork));
            assert!(check_payee(&test, n, false, true).unwrap().1);
        }
        assert_eq!(check_payee(&test, Network::Main, true, true).err(), Some(Error::WrongNetwork));
    }
}

/// A transparent payee keeps the other rules: amounts, no memo (ZIP 321), the
/// total and the number of payees.
#[test]
fn transparent_payee_keeps_the_other_rules() {
    let t = p2pkh(T, 7);
    let max = 5000;
    let check = |uri: &str| check_request(uri, Network::Test, max, true, true, 2);
    assert_eq!(check(&format!("zcash:{t}?amount=0.00001&memo=aGk")).err(), Some(Error::Malformed("ZIP 321 URI")));
    assert!(check(&format!("zcash:{t}?amount=0")).is_err());
    assert_eq!(check(&format!("zcash:{t}")).err(), Some(Error::Amount("missing amount")));
    assert_eq!(check(&format!("zcash:{t}?amount=0.00005001")).err(), Some(Error::Amount("total above limit")));
    let ok = check(&format!("zcash:{t}?amount=0.00005&label=Shop&message=order%201")).unwrap();
    assert_eq!((ok[0].label.as_deref(), ok[0].message.as_deref()), (Some("Shop"), Some("order 1")));
    let three: Vec<_> = (1..=3).map(|b| public(p2pkh(T, b), 1)).collect();
    assert_eq!(build_request(&three, Network::Test, max, true, true, 2).err(), Some(Error::TooManyPayments { max: 2 }));
    assert_eq!(build_request(&three[..2], Network::Test, max, false, true, 0).err(), Some(Error::MultiRecipientUnsupported));
    assert_eq!(build_request(&[public(t, 0)], Network::Test, max, false, true, 0).err(), Some(Error::Amount("zero amount")));
}

/// §6.1 `max_payments`: more payments than the wallet declared are refused
/// when building and when checking; at the limit and with no limit (0) they pass.
#[test]
fn declared_payment_limit() {
    let max = MAX_MONEY_ZAT;
    let specs: Vec<PaymentSpec> = (1..=4u8).map(|b| spec(both(T, b), 1000)).collect();
    let uri4 = build_request(&specs, Network::Test, max, true, true, 0).unwrap();
    for limit in [2u16, 3] {
        let e = Some(Error::TooManyPayments { max: limit });
        assert_eq!(build_request(&specs, Network::Test, max, true, true, limit).err(), e);
        assert_eq!(check_request(&uri4, Network::Test, max, true, true, limit).err(), e);
        let at = &specs[..limit as usize];
        let uri = build_request(at, Network::Test, max, true, true, limit).unwrap();
        assert_eq!(check_request(&uri, Network::Test, max, true, true, limit).unwrap().len(), limit as usize);
    }
    assert_eq!(check_request(&uri4, Network::Test, max, true, true, 4).unwrap().len(), 4);
    assert_eq!(check_request(&uri4, Network::Test, max, true, true, u16::MAX).unwrap().len(), 4);
    // a single payee is never limited; multiRecipient is still checked first
    let uri1 = build_request(&specs[..1], Network::Test, max, false, true, 0).unwrap();
    assert!(check_request(&uri1, Network::Test, max, false, true, 0).is_ok());
    assert_eq!(check_request(&uri4, Network::Test, max, false, true, 2).err(), Some(Error::MultiRecipientUnsupported));
    assert_eq!(build_request(&specs, Network::Test, max, false, true, 2).err(), Some(Error::MultiRecipientUnsupported));
    assert_eq!(check_count(5, 4), Err(Error::TooManyPayments { max: 4 }));
    assert_eq!(check_count(4, 4), Ok(()));
    assert_eq!(check_count(usize::MAX, 0), Ok(()));
}

const RT: NetworkType = NetworkType::Regtest;
/// Encoded by zcash_address 0.15.1's own tests (src/encoding.rs, `sapling`
/// and `unified`): an all-zero Sapling receiver, plain and in a R0 UA.
const RT_SAPLING_ZERO: &str =
    "zregtestsapling1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqknpr3m";
const RT_UA_SAPLING_ZERO: &str = "uregtest15xk7vj4grjkay6mnfl93dhsflc2yeunhxwdh38rul0rq3dfhzzxgm5szjuvtqdha4t4p2q02ks0jgzrhjkrav70z9xlvq0plpcjkd5z3";

/// §6.1 / §6.2 rules 1, 2, 7 on regtest: classified as on test, by its own HRPs.
#[test]
fn regtest_addresses() {
    let max = MAX_MONEY_ZAT;
    let r = Network::Regtest;
    // accepted on regtest, refused as another network on test and main
    let payable = [both(RT, 1), ua(RT, vec![Receiver::Orchard([2; 43])]), ua(RT, vec![Receiver::Orchard([3; 43]), Receiver::P2pkh([4; 20])])];
    for a in &payable {
        assert!(check_payee(a, r, true, false).is_ok(), "{a}");
        assert_eq!(check_payee(a, Network::Test, true, false).err(), Some(Error::WrongNetwork), "{a}");
        assert_eq!(check_payee(a, Network::Main, true, false).err(), Some(Error::WrongNetwork), "{a}");
    }
    assert!(ua(RT, vec![Receiver::Orchard([2; 43])]).starts_with("uregtest1"));
    // Sapling-only on regtest (ZIP 219), refused as another network on test and main
    for a in [
        RT_SAPLING_ZERO.to_string(),
        RT_UA_SAPLING_ZERO.to_string(),
        sapling(RT, 1),
        ua(RT, vec![Receiver::Sapling([3; 43]), Receiver::P2pkh([4; 20])]),
    ] {
        assert_eq!(check_payee(&a, r, true, false).err(), Some(Error::NotShielded), "{a}");
        assert_eq!(check_payee(&a, Network::Test, true, false).err(), Some(Error::WrongNetwork), "{a}");
        assert_eq!(check_payee(&a, Network::Main, true, false).err(), Some(Error::WrongNetwork), "{a}");
    }
    assert!(RT_SAPLING_ZERO.starts_with("zregtestsapling1") && sapling(RT, 1).starts_with("zregtestsapling1"));
    // test and main addresses are another network on regtest
    for a in [both(T, 1), ua(T, vec![Receiver::Orchard([2; 43])]), sapling(T, 1), both(NetworkType::Main, 1)] {
        assert_eq!(check_payee(&a, r, true, false).err(), Some(Error::WrongNetwork), "{a}");
    }
    // not shielded on regtest: transparent (regtest shares test's Base58Check
    // prefixes), TEX, and a UA with no shielded receiver
    for a in [
        ZcashAddress::from_transparent_p2pkh(RT, [7; 20]).encode(),
        ZcashAddress::from_transparent_p2sh(RT, [8; 20]).encode(),
        ZcashAddress::from_transparent_p2pkh(T, [7; 20]).encode(),
        ZcashAddress::from_tex(RT, [9; 20]).encode(),
        ua_r2(RT, vec![Receiver::P2pkh([4; 20]), Receiver::Unknown { typecode: 0x30, data: vec![1; 10] }]),
    ] {
        assert_eq!(check_payee(&a, r, true, false).err(), Some(Error::NotShielded), "{a}");
    }
    assert!(ZcashAddress::from_tex(RT, [9; 20]).encode().starts_with("texregtest1"));
    // rule 7: an Orchard receiver on regtest needs nu63
    let orchard = both(RT, 3);
    assert_eq!(check_payee(&orchard, r, false, false).err(), Some(Error::OrchardNeedsNu63));
    assert!(check_payee(&orchard, r, true, false).is_ok());
    // a request built for regtest checks on regtest only
    let uri = build_request(&[spec(orchard.clone(), 1000), spec(both(RT, 4), 2000)], r, max, true, true, 0).unwrap();
    assert_eq!(check_request(&uri, r, max, true, true, 0).unwrap().len(), 2);
    assert_eq!(check_request(&uri, Network::Test, max, true, true, 0).err(), Some(Error::WrongNetwork));
    assert_eq!(single_payee_uri(&spec(both(T, 1), 1), r).err(), Some(Error::WrongNetwork));
    let sap_rt = format!("zcash:?address={orchard}&amount=0.001&address.1={RT_SAPLING_ZERO}&amount.1=0.002");
    assert_eq!(check_request(&sap_rt, r, max, true, true, 0).err(), Some(Error::NotShielded));
}

fn form_check(q: &str) -> Result<Vec<CheckedPayment>, Error> {
    check_request(&format!("zcash:{}?{q}", both(T, 1)), Network::Test, MAX_MONEY_ZAT, true, true, 0)
}

#[test]
fn uri_percent_sign_must_begin_two_hex_digits() {
    for q in ["amount=1&x=a%ZZ", "amount=1&label=a%+20b", "amount=1&label=a%2", "amount=1&message=%", "amount=1&x=%G0"] {
        assert_eq!(form_check(q).err(), Some(Error::Malformed("ZIP 321 percent escape")), "{q}");
    }
}

#[test]
fn uri_parameter_must_be_non_empty_with_a_value() {
    for q in ["amount=1&&label=Ana", "amount=1&", "&amount=1", "", "amount=1&x", "amount=1&req-x"] {
        assert_eq!(form_check(q).err(), Some(Error::Malformed("ZIP 321 parameter without a value")), "{q}");
    }
}

#[test]
fn uri_value_must_decode_to_utf8_known_or_not() {
    for q in ["amount=1&labl=%C3", "amount=1&x=%FF%FE", "amount=1&message=%E2%80"] {
        assert_eq!(form_check(q).err(), Some(Error::Malformed("ZIP 321 value not UTF-8")), "{q}");
    }
}

#[test]
fn uri_honest_values_pass_the_form_check() {
    // escapes in either case, '+' literal, multi-byte UTF-8, an unknown
    // parameter with an empty value
    for q in ["amount=1&label=Zo%C3%AB%20%e2%9c%93", "amount=1&label=a+b", "amount=1&x=", "amount=0.5&message=hi%21"] {
        assert!(form_check(q).is_ok(), "{q}: {:?}", form_check(q).err());
    }
}

/// The payee read from a request for `a`, built from it and carrying it.
fn read_back(a: &str) -> Vec<String> {
    let built = build_request(&[spec(a.into(), 1000)], Network::Test, MAX_MONEY_ZAT, false, true, 0).unwrap();
    [built, format!("zcash:{a}?amount=1")]
        .iter()
        .map(|uri| check_request(uri, Network::Test, MAX_MONEY_ZAT, false, true, 0).unwrap().remove(0).address)
        .collect()
}

/// ZIP 316: an all-uppercase string is its lowercase form; mixed case is no address.
#[test]
fn uppercase_is_the_same_payee_and_mixed_case_is_refused() {
    let zu = ua_r2(T, vec![Receiver::Orchard([2; 43])]);
    let tu = ua_r2(T, vec![Receiver::Orchard([2; 43]), Receiver::P2pkh([4; 20])]);
    assert!(zu.starts_with("zutest1") && tu.starts_with("tutest1"));
    for a in [both(T, 1), zu, tu] {
        let upper = a.to_uppercase();
        assert_eq!(check_payee(&upper, Network::Test, true, false), check_payee(&a, Network::Test, true, false));
        assert_eq!(read_back(&upper), [a.clone(), a.clone()]);
        assert_eq!(check_payee(&upper, Network::Main, true, false).err(), Some(Error::WrongNetwork));
        let last = a.rfind(|c: char| c.is_ascii_lowercase()).unwrap();
        let one_upper = a[..last].to_string() + &a[last..].to_uppercase();
        let upper_hrp = a.replacen("test1", "TEST1", 1);
        for mixed in [one_upper, upper_hrp] {
            assert_eq!(check_payee(&mixed, Network::Test, true, false).err(), Some(Error::NotShielded), "{mixed}");
            let uri = format!("zcash:{mixed}?amount=1");
            assert_eq!(check_request(&uri, Network::Test, MAX_MONEY_ZAT, false, true, 0).err(), Some(Error::Malformed("ZIP 321 URI")));
        }
    }
    // uppercase changes no other rule
    assert_eq!(check_payee(&sapling(T, 1).to_uppercase(), Network::Test, true, false).err(), Some(Error::NotShielded));
}

/// §6.2: the text before the query is an address alone; the ZIP 321 parser
/// takes one with whitespace around it.
#[test]
fn uri_address_is_letters_and_digits() {
    let a = both(T, 1);
    let check = |uri: &str| check_request(uri, Network::Test, MAX_MONEY_ZAT, false, true, 0);
    for uri in [
        format!("zcash: {a}?amount=1"),
        format!("zcash:{a} ?amount=1"),
        format!("zcash:{a}\n?amount=1"),
        format!("zcash:\u{a0}{a}?amount=1"),
        format!("zcash:{a}\n"),
    ] {
        assert_eq!(check(&uri).err(), Some(Error::Malformed("ZIP 321 address")), "{uri:?}");
    }
    assert!(check(&format!("zcash:{a}?amount=1")).is_ok());
    assert!(check(&format!("zcash:?address={a}&amount=1")).is_ok());
    // a pasted address is sent without the whitespace around it
    assert_eq!(check_payee(&format!(" {a}\n"), Network::Test, true, false).unwrap().0.encode(), a);
}

/// `memo` as the base64url value of a ZIP 321 memo parameter.
fn b64(memo: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(memo)
}

fn memo_check(memo: &[u8]) -> Result<Option<String>, Error> {
    Ok(form_check(&format!("amount=1&memo={}", b64(memo)))?.remove(0).memo)
}

/// §6.2 rule 6: a memo is ZIP 302 text of rule 8's characters and U+000A.
#[test]
fn memo_is_text_the_wallet_can_show() {
    // honest: text, with line feeds, of every length up to 512 bytes, with
    // the zero padding written out, and the characters rule 8 allows
    let longest = "é".repeat(256);
    for m in ["Thanks!", "Dinner\nTaxi\n", "\nhi", "Zoë ✓ 東京", "x\u{200F}\u{200D}y", longest.as_str()] {
        assert_eq!(memo_check(m.as_bytes()), Ok(Some(m.to_string())), "{m:?}");
    }
    assert_eq!(memo_check(b"hi\0\0\0"), Ok(Some("hi".into())));
    // no memo: absent, "no memo" (0xF6, then zeros) short and at full length, and empty text
    assert_eq!(form_check("amount=1").unwrap()[0].memo, None);
    let mut no_memo = [0u8; 512];
    for m in [&[0xF6][..], &[], &[0], &no_memo.clone()] {
        assert_eq!(memo_check(m), Ok(None), "{m:?}");
    }
    no_memo[0] = 0xF6;
    assert_eq!(memo_check(&no_memo), Ok(None));
    // refused, not text: 0xF6 with a byte after it, reserved leads, arbitrary
    // bytes, and text that is not UTF-8
    no_memo[511] = 1;
    for m in [&no_memo[..], &[0xF5], &[0xF6, 1], &[0xF7], &[0xFE, b'a'], &[0xFF], b"\xFFhi", b"a\xC3", b"\xC0\xAF"] {
        assert_eq!(memo_check(m), Err(Error::Memo("not text")), "{m:?}");
    }
    // refused, text that breaks rule 8: what a wallet could not show whole
    for m in ["a\0b", "\0a", "a\r\nb", "a\tb", "a\u{7F}", "a\u{85}", "a\u{2028}b", "a\u{202E}b", "\u{2066}", "\u{200B}", "\u{FEFF}a", "a\u{E0041}", "\u{3164}", "a\u{FE0F}", "\u{2764}\n\u{FE0F}"] {
        assert_eq!(memo_check(m.as_bytes()), Err(Error::Memo("control character")), "{m:?}");
    }
    // refused, text with nothing to show
    for m in [" ", "\n", " \n\u{3000}", "\u{200D}", "\u{2800}"] {
        assert_eq!(memo_check(m.as_bytes()), Err(Error::Memo("blank")), "{m:?}");
    }
    // longer than a memo field, or not base64url: no ZIP 321 URI
    for q in [format!("amount=1&memo={}", b64(&[b'a'; 513])), "amount=1&memo=a+b".into(), "amount=1&memo=YQ==".into()] {
        assert_eq!(form_check(&q).err(), Some(Error::Malformed("ZIP 321 URI")), "{q}");
    }
    // unused bits that are not zero, after one byte and after two
    for (memo, spelt, others) in [("a", "YQ", ["YR", "YX", "Yf"]), ("ab", "YWI", ["YWJ", "YWK", "YWL"])] {
        assert_eq!(form_check(&format!("amount=1&memo={spelt}")).unwrap()[0].memo.as_deref(), Some(memo));
        for x in others {
            assert_eq!(form_check(&format!("amount=1&memo={x}")).err(), Some(Error::Malformed("ZIP 321 URI")), "{x}");
        }
    }
}

/// A memo that breaks rule 6 refuses the whole request, whichever payee it
/// is for; honest memos reach the payee they name.
#[test]
fn a_bad_memo_refuses_the_whole_request() {
    let (a, b) = (both(T, 1), both(T, 2));
    let check = |m0: &[u8], m1: &[u8]| {
        let uri = format!("zcash:?address={a}&amount=1&memo={}&address.1={b}&amount.1=1&memo.1={}", b64(m0), b64(m1));
        check_request(&uri, Network::Test, MAX_MONEY_ZAT, true, true, 0)
    };
    let got = check(b"one", b"two").unwrap();
    assert_eq!((got[0].memo.as_deref(), got[1].memo.as_deref()), (Some("one"), Some("two")));
    assert_eq!(check(&[0xFF, 1], b"two").err(), Some(Error::Memo("not text")));
    assert_eq!(check(b"one", &[0xFF, 1]).err(), Some(Error::Memo("not text")));
    assert_eq!(check(b"one", "tw\u{202E}o".as_bytes()).err(), Some(Error::Memo("control character")));
}

#[test]
fn message_is_returned_whole() {
    let get = |q: &str| form_check(q).unwrap().remove(0).message;
    assert_eq!(get("amount=1&message=Dinner%20split").as_deref(), Some("Dinner split"));
    assert_eq!(get("amount=1&message="), None);
    assert_eq!(get("amount=1"), None);
    let long = "m".repeat(3000);
    assert_eq!(get(&format!("amount=1&message={long}")), Some(long));
    // a line feed is a memo's only
    assert_eq!(form_check("amount=1&message=a%0Ab").err(), Some(Error::Label("control character")));
}

/// Every parameter of ZIP 321 ("Query Keys", and the `otherparam` and
/// `reqparam` productions), with what [`check_request`] does with it: the
/// field that returns it, refusal, or, for an optional parameter ZIP 321 does
/// not define, no effect on anything returned. A parameter that says
/// something of the payment and is not returned is refused.
#[test]
fn every_zip321_parameter_is_returned_refused_or_without_effect() {
    enum Fate {
        Returned(fn(&CheckedPayment) -> Option<&str>),
        Refused(Error),
        NoEffect,
    }
    use Fate::*;
    let (a, b) = (both(T, 1), both(T, 2));
    let check = |q: &str| check_request(&format!("zcash:?{q}"), Network::Test, MAX_MONEY_ZAT, true, true, 0);
    // names every field: one added to CheckedPayment needs a line here
    let fields = |p: &CheckedPayment| {
        // `transparent` follows from the address
        let CheckedPayment { address, amount_zat, label, memo, message, transparent: _ } = p.clone();
        (address, amount_zat, label, memo, message)
    };
    let base = format!("address={a}&amount=1");
    let plain = check(&base).unwrap();
    assert_eq!(fields(&plain[0]), (a.clone(), 100_000_000, None, None, None));

    // address and amount: every payment has both, so another value shows as another payment
    assert_eq!(fields(&check(&format!("address={b}&amount=1")).unwrap()[0]), (b.clone(), 100_000_000, None, None, None));
    assert_eq!(fields(&check(&format!("address={a}&amount=1.00000001")).unwrap()[0]), (a.clone(), 100_000_001, None, None, None));

    let optional: [(&str, String, Fate); 9] = [
        ("label", "Ana".into(), Returned(|p| p.label.as_deref())),
        ("message", "Ana".into(), Returned(|p| p.message.as_deref())),
        ("memo", b64(b"Ana"), Returned(|p| p.memo.as_deref())),
        ("memo", b64(&[0xFF, 1]), Refused(Error::Memo("not text"))),
        ("req-expiry", "1".into(), Refused(Error::Malformed("ZIP 321 URI"))),
        ("req-memo", b64(b"Ana"), Refused(Error::Malformed("ZIP 321 URI"))),
        ("x-note", "Ana".into(), NoEffect),
        ("expiry", "1".into(), NoEffect),
        ("Memo", b64(b"Ana"), NoEffect), // keys are case-sensitive
    ];
    for (key, value, fate) in &optional {
        // on the only payment, and on the second of two
        let one = check(&format!("{base}&{key}={value}"));
        let two = check(&format!("{base}&address.1={b}&amount.1=2&{key}.1={value}"));
        let two_plain = check(&format!("{base}&address.1={b}&amount.1=2")).unwrap();
        match fate {
            Returned(field) => {
                let (one, two) = (one.unwrap(), two.unwrap());
                assert_eq!(field(&one[0]), Some("Ana"), "{key}");
                assert_eq!((field(&two[0]), field(&two[1])), (None, Some("Ana")), "{key}.1");
                assert_eq!((&one[0].address, one[0].amount_zat), (&a, 100_000_000), "{key}");
            }
            Refused(e) => {
                assert_eq!(one.as_ref(), Err(e), "{key}");
                assert_eq!(two.as_ref(), Err(e), "{key}.1");
            }
            NoEffect => {
                assert_eq!(one.unwrap(), plain, "{key}");
                assert_eq!(two.unwrap(), two_plain, "{key}.1");
            }
        }
    }
}
