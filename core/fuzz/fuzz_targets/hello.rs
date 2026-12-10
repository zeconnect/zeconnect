//! WalletHello and AppHello decode (§6.1), and the block framing they
//! travel in (§4.2). Checked: canonical round trips.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::codec::{block, unblock};
use zeconnect::messages::{AppHello, WalletHello};

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = WalletHello::decode(data) {
        assert_eq!(h.encode().unwrap(), data);
    }
    if let Ok(h) = AppHello::decode(data) {
        assert_eq!(h.encode().unwrap(), data);
    }
    if let Ok(body) = unblock(data) {
        assert_eq!(block(data.len(), body).unwrap(), data);
    }
});
