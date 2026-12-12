//! Request paths (parse_path, §3). Checked: a path is accepted exactly
//! when it is `/m/` and 32 lowercase hex digits, and names that id.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zeconnect_mailbox::parse_path;

fuzz_target!(|data: &[u8]| {
    let Ok(path) = std::str::from_utf8(data) else { return };
    let want = path.strip_prefix("/m/").filter(|h| h.len() == 32 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    match (parse_path(path), want) {
        (Some(id), Some(hex)) => {
            let back: String = id.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(back, hex);
        }
        (None, None) => {}
        (got, want) => panic!("{path:?}: {got:?} vs {want:?}"),
    }
});
