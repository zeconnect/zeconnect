//! Message 2 at the wallet (§4.3): the raw frame, and an app that seals a
//! fuzzed AppHello block under the real transcript, to wallets with and
//! without `handoffReturn` (§6.1 return_link).
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::handshake::MSG2_BLOCK;
use zeconnect::messages::{CAP_HANDOFF_RETURN, WalletHello};
use zeconnect_fuzz::{Input, NOW, fit, offer_with, wh};

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(mode) = inp.u8() else { return };
    let bit5 = mode & 2 != 0;
    let hello = WalletHello { caps: wh().caps | if bit5 { CAP_HANDOFF_RETURN } else { 0 }, ..wh() };
    let (mut app, m0, mut w, mut ra, mut rw) = offer_with(3, hello);
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    let frame = if mode % 2 == 0 {
        inp.0.to_vec()
    } else {
        app.fuzz_on_msg1(&m1.frame, NOW + 1, &mut ra, &fit::<MSG2_BLOCK>(inp.0)).unwrap().1.frame
    };
    if let Ok(p) = w.on_msg2(&frame, NOW) {
        assert!(bit5 || p.peer_hello.return_link.is_none(), "return_link only to a bit-5 wallet");
        assert_eq!(p.handoff_return.is_some(), p.peer_hello.return_link.is_some());
        let enc = p.peer_hello.encode().unwrap();
        if mode % 2 == 1 {
            let blk = fit::<MSG2_BLOCK>(inp.0);
            assert_eq!(&blk[2..2 + enc.len()], &enc[..], "accepted AppHello is the one sent");
        }
    }
});
