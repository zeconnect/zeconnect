//! Message 1 at the app (§4.2): the raw frame, and wallets that seal a
//! fuzzed `pkE` or a fuzzed WalletHello block under the real transcript.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::crypto::{self, KEM_PK_LEN};
use zeconnect::handshake::{MSG1_BLOCK, NONCE_LEN};
use zeconnect::messages::WalletHello;
use zeconnect_fuzz::{Input, NOW, Seeded, fit, offer, wh};

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(mode) = inp.u8() else { return };
    let (mut app, m0, mut w, mut ra, mut rw) = offer(2);
    let frame = match mode % 3 {
        0 => inp.0.to_vec(),
        m => {
            // pkE, the wallet's code nonce (any 32 bytes), the blocked hello
            let mut pt1 = [0u8; KEM_PK_LEN + NONCE_LEN + MSG1_BLOCK];
            if m == 1 {
                let (_, pk_e) = crypto::kem_keygen(&mut Seeded([7; 32], 0));
                pt1[..KEM_PK_LEN].copy_from_slice(&pk_e);
                pt1[KEM_PK_LEN + NONCE_LEN..].copy_from_slice(&fit::<MSG1_BLOCK>(inp.0));
            } else {
                pt1[..KEM_PK_LEN].copy_from_slice(&fit::<KEM_PK_LEN>(inp.0));
                let blk = zeconnect::codec::block(MSG1_BLOCK, &wh().encode().unwrap()).unwrap();
                pt1[KEM_PK_LEN + NONCE_LEN..].copy_from_slice(&blk);
            }
            w.fuzz_on_msg0(&m0.frame, NOW, &mut rw, &pt1).unwrap().frame
        }
    };
    if let Ok((paired, _m2)) = app.on_msg1(&frame, NOW + 1, &mut ra) {
        // what the app accepted is a WalletHello that encodes to what was sent
        let h: WalletHello = paired.peer_hello;
        let enc = h.encode().unwrap();
        if mode % 3 == 1 {
            let mut blk = fit::<MSG1_BLOCK>(inp.0).to_vec();
            blk.truncate(2 + enc.len());
            assert_eq!(&blk[2..], &enc[..]);
        }
    }
});
