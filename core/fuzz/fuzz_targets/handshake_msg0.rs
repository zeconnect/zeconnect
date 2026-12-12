//! Message 0 at the wallet (§4.1): the raw frame, and plaintexts sealed
//! under the offer's message 0 key so the padding and commitment checks run.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::crypto::{self, FRAME_LEN, KEM_PK_LEN};
use zeconnect::handshake::{MSG0_PT, fuzz_msg0_key, handshake_id};
use zeconnect::offer::Offer;
use zeconnect_fuzz::{Input, NOW, fit, offer};

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(mode) = inp.u8() else { return };
    let (app, m0, mut w, _, mut rw) = offer(1);
    let psk = Offer::from_text(&app.offer_text().unwrap()).unwrap().0.psk;
    let key = fuzz_msg0_key(&psk);
    let id0 = handshake_id(&psk, 0);
    let frame = match mode % 3 {
        0 => inp.0.to_vec(),
        1 => crypto::seal(&key, 0, &id0, &fit::<MSG0_PT>(inp.0)),
        _ => {
            // the honest key and nonce commitment with fuzzed padding
            let mut pt = crypto::open(&key, 0, &id0, &m0.frame).unwrap();
            let pad = inp.0;
            let at = KEM_PK_LEN + 32;
            let k = pad.len().min(MSG0_PT - at);
            pt[at..at + k].copy_from_slice(&pad[..k]);
            crypto::seal(&key, 0, &id0, &pt)
        }
    };
    let r = w.on_msg0(&frame, NOW, &mut rw);
    if frame.len() != FRAME_LEN {
        assert!(r.is_err());
    }
    if mode % 3 == 2 && inp.0.iter().all(|&b| b == 0) {
        assert!(r.is_ok(), "honest message 0 accepted");
    }
});
