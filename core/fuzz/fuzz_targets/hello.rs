//! WalletHello and AppHello decode (§6.1), and the block framing they
//! travel in (§4.2). Checked: canonical round trips, and no
//! `return_link` decoded for a wallet without bit 5, and no `max_zat` 0
//! for a wallet without `viewOnly` (ACCESS §3).
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::codec::{block, unblock};
use zeconnect::messages::{AppHello, CAP_HANDOFF_RETURN, CAP_VIEW_ONLY, WalletHello};

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = WalletHello::decode(data) {
        assert_eq!(h.encode().unwrap(), data);
    }
    for caps in [0, CAP_HANDOFF_RETURN, CAP_VIEW_ONLY, CAP_HANDOFF_RETURN | CAP_VIEW_ONLY] {
        if let Ok(h) = AppHello::decode(data, caps) {
            assert!(caps & CAP_HANDOFF_RETURN != 0 || h.return_link.is_none());
            assert!(caps & CAP_VIEW_ONLY != 0 || h.max_zat != 0);
            assert_eq!(h.encode().unwrap(), data);
        }
    }
    if let Ok(body) = unblock(data) {
        assert_eq!(block(data.len(), body).unwrap(), data);
    }
});
