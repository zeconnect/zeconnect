//! RequestStatusQuery and RequestStatusAnswer body decode (§6.4).
//! Checked: canonical round trip, with and without `lifecycle`, and that no
//! answer reads as both.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::messages::{RequestStatusAnswer, RequestStatusQuery};

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = RequestStatusQuery::decode(data) {
        assert_eq!(q.encode(), data);
    }
    let read = [false, true].map(|lifecycle| {
        let a = RequestStatusAnswer::decode(data, lifecycle).ok()?;
        assert_eq!(a.encode(lifecycle).unwrap(), data);
        Some(a)
    });
    assert!(read[0].is_none() || read[1].is_none());
});
