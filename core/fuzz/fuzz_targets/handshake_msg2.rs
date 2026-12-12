//! Message 2 at the wallet (§4.3): the raw frame, and an app that seals a
//! fuzzed AppHello block under the real transcript.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::handshake::MSG2_BLOCK;
use zeconnect_fuzz::{Input, NOW, fit, offer};

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(mode) = inp.u8() else { return };
    let (mut app, m0, mut w, mut ra, mut rw) = offer(3);
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    let frame = if mode % 2 == 0 {
        inp.0.to_vec()
    } else {
        app.fuzz_on_msg1(&m1.frame, NOW + 1, &mut ra, &fit::<MSG2_BLOCK>(inp.0)).unwrap().1.frame
    };
    if let Ok(p) = w.on_msg2(&frame, NOW) {
        let enc = p.peer_hello.encode().unwrap();
        if mode % 2 == 1 {
            let blk = fit::<MSG2_BLOCK>(inp.0);
            assert_eq!(&blk[2..2 + enc.len()], &enc[..], "accepted AppHello is the one sent");
        }
    }
});
