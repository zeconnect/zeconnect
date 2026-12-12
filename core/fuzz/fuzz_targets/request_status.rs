//! RequestStatusQuery and RequestStatusAnswer body decode (§6.4).
//! Checked: canonical round trip.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::messages::{RequestStatusAnswer, RequestStatusQuery};

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = RequestStatusQuery::decode(data) {
        assert_eq!(q.encode(), data);
    }
    if let Ok(a) = RequestStatusAnswer::decode(data) {
        assert_eq!(a.encode().unwrap(), data);
    }
});
