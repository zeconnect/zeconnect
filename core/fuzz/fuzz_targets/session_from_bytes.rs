//! Saved session bytes (Session::from_bytes), as storage hands them back.
//! Checked: what loads saves; a state of the version `to_bytes` writes saves to the same bytes;
//! saving is idempotent; a loaded session polls and receives without panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect::session::Session;
use zeconnect_fuzz::Seeded;

fuzz_target!(|data: &[u8]| {
    let Ok(mut s) = Session::from_bytes(data) else { return };
    let b = s.to_bytes().expect("a loaded session saves");
    if data[0] == b[0] {
        assert_eq!(&b[..], data, "a state of the current version saves to its own bytes");
    }
    let again = Session::from_bytes(&b).expect("saved bytes load").to_bytes().unwrap();
    assert_eq!(again, b);
    let ids = s.poll_ids(3);
    if let Some(id) = ids.first() {
        let _ = s.receive(id, &[0u8; 4096], &mut Seeded([1; 32], 0));
    }
    let _ = s.rekey_due(1_800_000_000);
});
