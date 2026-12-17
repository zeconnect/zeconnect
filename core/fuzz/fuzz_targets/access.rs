//! Access module bodies (docs/ACCESS.md §2-§8). The first byte selects the
//! message type, 0x40..=0x49; an AddressAnswer reads the network from bit 4
//! of it, a CanPayQuery its max_zat from the next 8 bytes. Then a sign-in
//! assembly takes the bytes as parts. Checked: nothing panics; a decoded
//! body re-encodes to its bytes; a set of parts completes only with a
//! signature that verifies.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::access::*;
use zeconnect::messages::Network;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else { return };
    let net = if sel & 0x10 != 0 { Network::Main } else { Network::Test };
    match sel & 0x0F {
        0 => {
            if let Ok(m) = AccessRequest::decode(body) {
                assert_eq!(m.encode(), body);
            }
        }
        1 => {
            if let Ok(m) = AccessGrant::decode(body) {
                assert_eq!(m.encode().unwrap(), body);
            }
        }
        2 => {
            if let Ok(m) = AddressQuery::decode(body) {
                assert_eq!(m.encode(), body);
            }
        }
        3 => {
            if let Ok(m) = AddressAnswer::decode(body, net) {
                assert_eq!(m.encode(net).unwrap(), body);
            }
        }
        4 => {
            if let Ok(m) = SignInRequest::decode(body) {
                assert_eq!(m.encode().unwrap(), body);
            }
        }
        5 => {
            if let Ok(m) = SignInPart::decode(body) {
                assert_eq!(m.encode().unwrap(), body);
            }
        }
        6 => {
            if let Ok(m) = HistoryQuery::decode(body) {
                assert_eq!(m.encode(), body);
            }
        }
        7 => {
            if let Ok(m) = HistoryAnswer::decode(body) {
                assert_eq!(m.encode().unwrap(), body);
            }
        }
        8 => {
            let Some((cap, rest)) = body.split_first_chunk::<8>() else { return };
            let max_zat = u64::from_be_bytes(*cap);
            if let Ok(m) = CanPayQuery::decode(rest, max_zat) {
                assert_eq!(m.encode(max_zat).unwrap(), rest);
            }
        }
        9 => {
            if let Ok(m) = CanPayAnswer::decode(body) {
                assert_eq!(m.encode(), body);
            }
        }
        _ => {
            // parts of a sign-in answer, each length-prefixed (u16)
            let req = SignInRequest {
                query_id: [1; 16],
                origin: "https://example.com".into(),
                nonce: [2; 32],
                issued_at: 1_800_000_000,
                expires: 1_800_000_600,
                algs: vec![1, 2, 3],
            };
            let mut asm = SignInAssembly::default();
            let mut rest = body;
            while let Some((n, tail)) = rest.split_first_chunk::<2>() {
                let n = (u16::from_be_bytes(*n) as usize).min(tail.len());
                let Ok(part) = SignInPart::decode(&tail[..n]) else { return };
                rest = &tail[n..];
                match asm.add(&req, part) {
                    Ok(Some(SignInOutcome::Signed { alg, public_key, signature })) => {
                        assert!(alg.verify(&public_key, &req.statement(alg, &public_key), &signature));
                        return;
                    }
                    Ok(Some(_)) | Err(_) => return,
                    Ok(None) => {}
                }
            }
        }
    }
});
