//! The FFI entry points that take host-supplied bytes or strings
//! (ffi/src/lib.rs): Session::from_bytes, Session::receive with a fetched
//! id of any length, the pairing steps' Fetched frames, the offer text,
//! check_payee, single_payee_uri, and the records a wallet host fills
//! (answers, request ids, txid lists, access decisions and answers, a
//! sign-in seed and account). Checked: no panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect_ffi as f;
use zeconnect_fuzz::{Input, NOW};

fn hello() -> f::WalletHello {
    f::WalletHello {
        wallet_name: "w".into(),
        network: f::Network::Test,
        multi_recipient: true,
        nu63: true,
        queries: true,
        max_payments: 0,
        swaps: true,
        handoff_return: true,
        access: true,
        view_only: true,
        lifecycle: true,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(sel) = inp.u8() else { return };
    let net = [f::Network::Main, f::Network::Test, f::Network::Regtest][(sel as usize >> 4) % 3];
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    match sel % 9 {
        0 => {
            let _ = f::Session::from_bytes(f::SessionBytes { bytes: inp.0.to_vec() });
        }
        1 => {
            let _ = f::WalletPairing::from_offer_text(s(inp.0), NOW, hello());
        }
        2 => {
            let _ = f::check_payee(s(inp.0), net, sel & 8 != 0);
        }
        3 => {
            let n = inp.u8().unwrap_or(0) as usize;
            let address = s(inp.take(n));
            let label = if sel & 8 != 0 { Some(s(inp.take(120))) } else { None };
            let amount_zat = u64::from_be_bytes(zeconnect_fuzz::fit::<8>(inp.0));
            let _ = f::single_payee_uri(f::PaymentSpec { address, amount_zat, label, transparent: true }, net);
        }
        4 | 5 => {
            // a paired session given fetched frames and wallet-host records
            let app = f::AppPairing::new(f::MailboxRoute { relay: "https://relay.example".into(), ohttp_relay: "https://ohttp.example".into(), keys_hash: vec![5; 32] }, f::AppHello { app_name: "a".into(), max_zat: 100_000_000, return_link: None }, NOW, 120).unwrap();
            let w = f::WalletPairing::from_offer_text(app.offer().unwrap().text, NOW, hello()).unwrap();
            let id_len = inp.u8().unwrap_or(16) as usize % 40;
            let id = inp.take(id_len).to_vec();
            let n = inp.u16().unwrap_or(0) as usize % 4200;
            let frame = inp.take(n).to_vec();
            let fetched = f::Fetched { id, frame };
            if sel % 9 == 4 {
                let _ = w.on_msg0(fetched.clone(), NOW);
                let _ = app.on_msg1(fetched.clone(), NOW);
                let _ = w.on_msg2(fetched, NOW);
            } else {
                let m1 = w.on_msg0(f::Fetched { id: w.offer().unwrap().msg0_id, frame: app.msg0().frame }, NOW).unwrap();
                let msg1_id = app.offer().unwrap().msg1_id;
                let paired = app.on_msg1(f::Fetched { id: msg1_id, frame: m1.frame }, NOW).unwrap();
                w.on_msg2(f::Fetched { id: w.offer().unwrap().msg2_id, frame: paired.msg2.frame }, NOW).unwrap();
                let ws = w.session().unwrap();
                let _ = ws.receive(fetched);
                let qid = inp.take(20).to_vec();
                let rid = inp.take(18).to_vec();
                let txid = inp.take(33).to_vec();
                let _ = ws.request_code(f::RequestId { request_id: rid.clone() });
                let _ = ws.answer_request_status(f::RequestStatusAnswer {
                    query_id: qid.clone(),
                    request_id: rid.clone(),
                    state: f::RequestState::Mined,
                    txid: txid.clone(),
                    height: 1,
                    swap: (sel & 8 != 0).then(|| f::SwapDetails {
                        provider: s(&qid),
                        deposit_address: s(&txid),
                        deposit_memo: String::new(),
                        reference: s(&rid),
                        quoted: s(&rid),
                    }),
                });
                let _ = ws.confirm_pairing();
                let _ = ws.answer_tx_status(f::TxStatusAnswer {
                    query_id: qid,
                    entries: vec![f::TxStatus { txid, state: f::TxState::Waiting, height: 0, received_zat: 0 }],
                });
                let bits = u32::from_be_bytes(zeconnect_fuzz::fit::<4>(inp.take(4)));
                let since = u64::from_be_bytes(zeconnect_fuzz::fit::<8>(inp.take(8)));
                let aid = inp.take(17).to_vec();
                let request_id = if sel & 8 != 0 { Some(aid.clone()) } else { None };
                let _ = ws.grant_access(f::AccessDecision { request_id, supported: bits, granted: bits >> 1, since });
                let _ = ws.answer_address(f::AddressAnswer { query_id: aid.clone(), address: s(inp.take(90)) });
                let seed = inp.take(40).to_vec();
                let _ = ws.answer_sign_in(f::SignInDecision { query_id: aid.clone(), approved: sel & 8 != 0, seed, account: bits, now: since });
                let entry = f::HistoryEntry { txid: inp.take(33).to_vec(), state: f::HistoryState::Mined, height: bits, time: since, in_zat: since, out_zat: 0 };
                let _ = ws.answer_history(f::HistoryAnswer { query_id: aid, read: true, since, next: 0, entries: vec![entry] });
                let a = app.session().unwrap();
                let _ = a.withdraw_request(f::RequestId { request_id: rid });
                let _ = a.accept_revoke();
                let _ = a.request_access(bits);
                let _ = a.request_sign_in(f::SignInRequest { query_id: vec![], origin: s(inp.take(40)), nonce: inp.take(33).to_vec(), issued_at: since, expires: since.wrapping_add(bits as u64), algs: vec![bits as u16] });
                let txids: Vec<Vec<u8>> = inp.0.chunks(31).map(|c| c.to_vec()).collect();
                let _ = app.session().unwrap().query_tx_status(f::TxIds { txids });
                let _ = f::Session::from_bytes(ws.to_bytes().unwrap()).unwrap();
            }
        }
        _ => {
            let _ = f::Session::from_bytes(f::SessionBytes { bytes: inp.0.to_vec() }).map(|x| x.info());
        }
    }
});
