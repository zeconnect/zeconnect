//! SwapPaymentRequest and SwapPaymentResult body decode (SWAP §2). The first
//! byte selects the message; for a request the next 8 bytes are the
//! receiver's max_zat. Checked: nothing panics; a decoded body re-encodes
//! to its bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::messages::{SwapPaymentRequest, SwapPaymentResult};

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else { return };
    if which & 1 == 0 {
        let Some((cap, body)) = rest.split_first_chunk::<8>() else { return };
        let max_zat = u64::from_be_bytes(*cap);
        if let Ok(r) = SwapPaymentRequest::decode(body, max_zat) {
            assert_eq!(r.encode(max_zat).unwrap(), body);
        }
    } else if let Ok(r) = SwapPaymentResult::decode(rest) {
        assert_eq!(r.encode().unwrap(), rest);
    }
});
