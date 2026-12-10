//! Store::open_file on a store file of three frames changed by the input:
//! each 3-byte step XORs one byte (big-endian u16 position, value), and a
//! last odd byte cuts the file to that many slots' worth of bytes past the
//! header. The load never panics; it refuses with InvalidData or loads,
//! and then the index is whole and every id either answers the very frame
//! PUT for it or is not held.
#![no_main]
use std::time::{Duration, Instant};
use libfuzzer_sys::fuzz_target;
use zeconnect_mailbox::{FRAME_LEN, HEADER_LEN, SLOT_LEN, Store};

const KEY: [u8; 32] = [7; 32];
const W: u64 = 1_800_000_000;
const R: Duration = Duration::from_secs(100);

fn id(i: u8) -> String {
    format!("/m/{:032x}", i)
}

fuzz_target!(|data: &[u8]| {
    let path = std::env::temp_dir().join(format!("zc-fuzz-store-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let t = Instant::now();
    {
        let (s, _) = Store::open_file_at(&path, &KEY, 8, R, W, t).unwrap();
        for i in 0..3u8 {
            assert_eq!(s.handle("PUT", &id(i), &vec![i; FRAME_LEN], t + Duration::from_secs(u64::from(i))).status, 201);
        }
    }
    let mut b = std::fs::read(&path).unwrap();
    let mut steps = data.chunks_exact(3);
    for s in &mut steps {
        let at = usize::from(u16::from_be_bytes([s[0], s[1]])) % b.len().max(1);
        if let Some(x) = b.get_mut(at) {
            *x ^= s[2];
        }
    }
    if let [cut] = steps.remainder() {
        b.truncate(HEADER_LEN + usize::from(*cut) * SLOT_LEN / 64);
    }
    std::fs::write(&path, &b).unwrap();
    let wall = W + u64::from(data.first().copied().unwrap_or(0) % 4) * 40;
    match Store::open_file_at(&path, &KEY, 8, R, wall, t) {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{e}"),
        Ok((s, l)) => {
            assert_eq!(s.len(), s.aged());
            assert_eq!(s.len(), l.held);
            assert!(l.held + l.expired + l.unopened <= 3, "{l:?}");
            for i in 0..3u8 {
                let a = s.handle("GET", &id(i), &[], t);
                assert!(a.status == 404 || (a.status, a.body) == (200, vec![i; FRAME_LEN]), "id {i}: {}", a.status);
            }
        }
    }
    let _ = std::fs::remove_file(&path);
});
