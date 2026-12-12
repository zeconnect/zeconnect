//! Offer bytes and offer text (§2), as a scanned QR code delivers them.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::handshake::WalletPairing;
use zeconnect::offer::Offer;
use zeconnect_fuzz::{NOW, wh};

fuzz_target!(|data: &[u8]| {
    if let Ok(o) = Offer::decode(data) {
        assert_eq!(&o.encode().unwrap()[..], data, "decoded offer re-encodes to its bytes");
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok((o, bytes)) = Offer::from_text(text) {
            assert_eq!(o.to_text().unwrap(), text, "offer text is canonical");
            assert_eq!(o.encode().unwrap(), bytes);
        }
        let _ = WalletPairing::from_offer_text(text, NOW, wh());
    }
});
