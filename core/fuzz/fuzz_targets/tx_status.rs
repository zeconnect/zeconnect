//! TxStatusQuery and TxStatusAnswer body decode (§6.5).
//! Checked: canonical round trip.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::messages::{TxStatusAnswer, TxStatusQuery};

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = TxStatusQuery::decode(data) {
        assert_eq!(q.encode().unwrap(), data);
    }
    if let Ok(a) = TxStatusAnswer::decode(data) {
        assert_eq!(a.encode().unwrap(), data);
    }
});
