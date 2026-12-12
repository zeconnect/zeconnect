//! PaymentResult body decode (§6.3). Checked: canonical round trip.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::messages::PaymentResult;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = PaymentResult::decode(data) {
        assert_eq!(r.encode().unwrap(), data);
    }
});
