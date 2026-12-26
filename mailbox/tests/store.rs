use std::time::{Duration, Instant};
mod support;

use zeconnect::ohttp::Op;
use zeconnect_mailbox::{Answer, DEFAULT_RETENTION, FRAME_LEN, HEADER_LEN, Loaded, SLOT_LEN, Store, parse_path};

const ID: &str = "/m/00112233445566778899aabbccddeeff";

fn temp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("zc-store-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("frames")
}

/// The same store in memory and in a file: every rule holds for both.
fn stores(name: &str, max: usize, retention: Duration) -> [(&'static str, Store); 2] {
    [("memory", Store::new(max, retention)), ("file", Store::with_file(&temp(name), max, retention).unwrap())]
}

/// GET leaves the frame; only DELETE removes it, and DELETE is idempotent.
#[test]
fn get_keeps_delete_removes() {
    for (_, s) in stores("gkdr", 10, Duration::from_secs(60)) {
        let t = Instant::now();
        let f = vec![7u8; FRAME_LEN];
        assert_eq!(s.handle("PUT", ID, &f, t).status, 201);
        assert_eq!(s.handle("PUT", ID, &vec![8u8; FRAME_LEN], t).status, 409); // second PUT to a held id
        for _ in 0..2 {
            // a reader whose first answer was lost reads the same frame again
            let g = s.handle("GET", ID, &[], t);
            assert_eq!((g.status, g.body), (200, f.clone()));
        }
        assert_eq!(s.handle("PUT", ID, &f, t).status, 409, "still held after GET");
        assert_eq!(s.handle("DELETE", ID, &[], t), Answer { status: 204, body: vec![] });
        assert_eq!(s.handle("GET", ID, &[], t).status, 404);
        assert_eq!(s.handle("DELETE", ID, &[], t).status, 204, "a retried DELETE");
        let other = "/m/ffeeddccbbaa99887766554433221100";
        assert_eq!(s.handle("DELETE", other, &[], t).status, 204, "an id that never held a frame");
        assert!(s.is_empty());
        // the id is free after DELETE; the session refuses a frame stored there again
        assert_eq!(s.handle("PUT", ID, &f, t).status, 201);
        // a DELETE removes only its own id
        assert_eq!(s.handle("PUT", other, &f, t).status, 201);
        assert_eq!(s.handle("DELETE", ID, &[], t).status, 204);
        assert_eq!(s.handle("GET", other, &[], t).status, 200);
        assert!(!s.is_empty(), "a held frame");
        assert_eq!(s.handle("DELETE", "/m/FFEEDDCCBBAA99887766554433221100", &[], t).status, 404, "path rule");
        assert_eq!(s.len(), 1);
    }
}

#[test]
fn frame_length_exact() {
    for (_, s) in stores("len", 10, Duration::from_secs(60)) {
        let t = Instant::now();
        for n in [0, FRAME_LEN - 1, FRAME_LEN + 1] {
            assert_eq!(s.handle("PUT", ID, &vec![1; n], t).status, 400, "len {n}");
        }
        assert!(s.is_empty());
        assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], t).status, 201);
    }
}

#[test]
fn paths_must_be_canonical() {
    for bad in ["/m/", "/m/00112233445566778899AABBCCDDEEFF", "/m/00112233445566778899aabbccddeef",
                "/m/00112233445566778899aabbccddeeff0", "/x/00112233445566778899aabbccddeeff",
                "/m/0011223344556677889-aabbccddeeff", "/m/00112233445566778899aabbccddeeff?x=1", "/m/+0112233445566778899aabbccddeeff"] {
        assert_eq!(parse_path(bad), None, "{bad}");
    }
    assert_eq!(parse_path(ID).unwrap()[15], 0xff);
}

/// A frame read but never deleted is dropped at the retention bound, and
/// GET does not extend it.
#[test]
fn unread_and_undeleted_frames_expire() {
    assert_eq!(DEFAULT_RETENTION, Duration::from_secs(1_209_600));
    for (_, s) in stores("expire", 10, DEFAULT_RETENTION) {
        let t = Instant::now();
        let f = vec![3u8; FRAME_LEN];
        assert_eq!(s.handle("PUT", ID, &f, t).status, 201);
        let last = t + DEFAULT_RETENTION - Duration::from_secs(1);
        assert_eq!(s.handle("GET", ID, &[], t + Duration::from_secs(7 * 24 * 3600)).status, 200);
        assert_eq!(s.handle("GET", ID, &[], last).status, 200, "GET does not renew");
        assert_eq!(s.handle("GET", ID, &[], t + DEFAULT_RETENTION).status, 404);
        assert!(s.is_empty());
    }
}

#[test]
fn expiry_capacity_and_methods() {
    for (_, s) in stores("cap", 2, Duration::from_secs(60)) {
        let t = Instant::now();
        let f = vec![0u8; FRAME_LEN];
        let id = |i: u8| format!("/m/{:032x}", i);
        assert_eq!(s.handle("PUT", &id(1), &f, t).status, 201);
        assert_eq!(s.handle("PUT", &id(2), &f, t).status, 201);
        assert_eq!(s.handle("PUT", &id(3), &f, t).status, 503); // full
        assert_eq!(s.handle("GET", &id(1), &[], t + Duration::from_secs(59)).status, 200); // before expiry
        assert_eq!(s.handle("GET", &id(2), &[], t + Duration::from_secs(60)).status, 404); // expired
        assert_eq!(s.handle("PUT", &id(3), &f, t + Duration::from_secs(60)).status, 201); // space freed
        for m in ["POST", "PATCH", "HEAD"] {
            assert_eq!(s.handle(m, &id(3), &[], t).status, 405, "{m}");
        }
        assert_eq!(s.handle("GET", &id(3), &[], t + Duration::from_secs(60)).status, 200, "untouched by refused methods");
    }
}

#[test]
fn over_http() {
    let c = support::Client::new(&support::serve(10));
    let id = [0x11u8; 16];
    let frame = vec![9u8; FRAME_LEN];
    assert_eq!(c.call(Op::Put, &id, &frame), (201, vec![]));
    assert_eq!(c.call(Op::Put, &id, &frame), (409, vec![]));
    assert_eq!(c.call(Op::Get, &id, &[]), (200, frame.clone()));
    assert_eq!(c.call(Op::Get, &id, &[]).0, 200, "kept until DELETE");
    assert_eq!(c.call(Op::Delete, &id, &[]), (204, vec![]));
    assert_eq!(c.call(Op::Get, &id, &[]), (404, vec![]));
    assert_eq!(c.call(Op::Delete, &id, &[]), (204, vec![]));
}

#[test]
fn direct_mailbox_paths_are_not_served() {
    let base = support::serve(10);
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let url = format!("{base}{ID}");
    assert_eq!(agent.put(&url).send(&vec![9u8; FRAME_LEN][..]).unwrap().status().as_u16(), 404);
    assert_eq!(agent.get(&url).call().unwrap().status().as_u16(), 404);
    assert_eq!(agent.delete(&url).call().unwrap().status().as_u16(), 404);
    // the gateway still serves
    assert_eq!(support::Client::new(&base).call(Op::Get, &[0u8; 16], &[]).0, 404);
}


#[test]
fn default_retention_is_the_rekey_offer_resend_interval() {
    // CONNECT §3 and §5.3: an offer that expired unread is sent again
    assert_eq!(DEFAULT_RETENTION.as_secs(), zeconnect::session::REKEY_RESEND_SECS);
    assert_eq!(DEFAULT_RETENTION.as_secs(), 1_209_600);
}

/// A file store keeps sealed slots: the frame and its id are not in the
/// file, and slots freed by DELETE or expiry are used again.
#[test]
fn a_file_holds_sealed_slots_and_reuses_them() {
    let path = temp("sealed");
    let s = Store::with_file(&path, 10, Duration::from_secs(60)).unwrap();
    let t = Instant::now();
    let frame: Vec<u8> = (0..FRAME_LEN).map(|i| (i % 7) as u8 + b'a').collect();
    assert_eq!(s.handle("PUT", ID, &frame, t).status, 201);
    let other = "/m/ffeeddccbbaa99887766554433221100";
    assert_eq!(s.handle("PUT", other, &vec![9; FRAME_LEN], t).status, 201);
    let disk = std::fs::read(&path).unwrap();
    assert_eq!(disk.len(), HEADER_LEN + 2 * SLOT_LEN);
    assert!(!disk.windows(64).any(|w| w == &frame[..64]), "the frame is not in the file");
    let id = parse_path(ID).unwrap();
    assert!(!disk.windows(16).any(|w| w == id), "the id is not in the file");
    // a freed slot is taken by the next PUT; both frames still read back
    assert_eq!(s.handle("DELETE", ID, &[], t).status, 204);
    let third = "/m/0000000000000000000000000000abcd";
    assert_eq!(s.handle("PUT", third, &vec![5; FRAME_LEN], t).status, 201);
    assert_eq!(std::fs::read(&path).unwrap().len(), HEADER_LEN + 2 * SLOT_LEN, "no new slot");
    assert_eq!(s.handle("GET", other, &[], t).body, vec![9; FRAME_LEN]);
    assert_eq!(s.handle("GET", third, &[], t).body, vec![5; FRAME_LEN]);
    // expiry frees slots too
    let later = t + Duration::from_secs(60);
    for i in 0..2u8 {
        assert_eq!(s.handle("PUT", &format!("/m/{:032x}", 100 + i), &vec![i; FRAME_LEN], later).status, 201);
    }
    assert_eq!(std::fs::read(&path).unwrap().len(), HEADER_LEN + 2 * SLOT_LEN, "expired slots reused");
    assert_eq!(s.len(), 2);
}

/// A PUT and DELETE repeated leave nothing behind: the age order holds
/// exactly the frames held.
#[test]
fn put_and_delete_repeated_leave_nothing_behind() {
    for (kind, s) in stores("churn", 10, Duration::from_secs(60)) {
        let t = Instant::now();
        for i in 0..1000u32 {
            let at = t + Duration::from_millis(u64::from(i));
            assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], at).status, 201, "{kind} {i}");
            assert_eq!(s.handle("DELETE", ID, &[], at).status, 204);
        }
        assert_eq!((s.len(), s.aged()), (0, 0), "{kind}");
        assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], t).status, 201);
        assert_eq!((s.len(), s.aged()), (1, 1), "{kind}");
    }
}

/// A new start on the same file empties it: nothing an earlier run stored
/// is held or readable.
#[test]
fn a_new_start_empties_the_file() {
    let path = temp("restart");
    let t = Instant::now();
    {
        let s = Store::with_file(&path, 10, Duration::from_secs(60)).unwrap();
        assert_eq!(s.handle("PUT", ID, &vec![4; FRAME_LEN], t).status, 201);
    }
    assert_eq!(std::fs::metadata(&path).unwrap().len(), (HEADER_LEN + SLOT_LEN) as u64);
    let s = Store::with_file(&path, 10, Duration::from_secs(60)).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), HEADER_LEN as u64);
    assert_eq!(s.handle("GET", ID, &[], t).status, 404);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(Store::with_file(path.parent().unwrap(), 10, Duration::from_secs(60)).is_err(), "a directory");
}

/// A slot changed on disk does not open: GET answers 500 and the frame
/// stays held. A slot that cannot be written answers 503 and holds nothing.
#[test]
fn a_damaged_or_unwritable_slot_is_an_error() {
    let path = temp("damaged");
    let s = Store::with_file(&path, 10, Duration::from_secs(60)).unwrap();
    let t = Instant::now();
    assert_eq!(s.handle("PUT", ID, &vec![6; FRAME_LEN], t).status, 201);
    let mut b = std::fs::read(&path).unwrap();
    b[100] ^= 1;
    std::fs::write(&path, &b).unwrap();
    assert_eq!(s.handle("GET", ID, &[], t).status, 500);
    assert_eq!(s.len(), 1);
    std::fs::write(&path, b"").unwrap();
    assert_eq!(s.handle("GET", ID, &[], t).status, 500, "a slot past the end");
    // a frame in a swapped slot does not open under the other's id
    let s = Store::with_file(&path, 10, Duration::from_secs(60)).unwrap();
    let other = "/m/ffeeddccbbaa99887766554433221100";
    assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], t).status, 201);
    assert_eq!(s.handle("PUT", other, &vec![2; FRAME_LEN], t).status, 201);
    let b = std::fs::read(&path).unwrap();
    let h = HEADER_LEN;
    let swapped = [&b[..h], &b[h + SLOT_LEN..], &b[h..h + SLOT_LEN]].concat();
    std::fs::write(&path, swapped).unwrap();
    assert_eq!(s.handle("GET", ID, &[], t).status, 500);
    assert_eq!(s.handle("GET", other, &[], t).status, 500);

    let ro = std::fs::File::open(&path).unwrap();
    let s = Store::with_open_file(ro, 10, Duration::from_secs(60));
    assert_eq!(s.handle("PUT", ID, &vec![3; FRAME_LEN], t).status, 503);
    assert_eq!((s.len(), s.aged()), (0, 0));
    assert_eq!(s.handle("GET", ID, &[], t).status, 404);
}

const KEY: [u8; 32] = [0x42; 32];
const W: u64 = 1_800_000_000;

fn id_n(i: u8) -> String {
    format!("/m/{:032x}", i)
}

fn slot_bytes(path: &std::path::Path, i: usize) -> Vec<u8> {
    let b = std::fs::read(path).unwrap();
    b[HEADER_LEN + i * SLOT_LEN..HEADER_LEN + (i + 1) * SLOT_LEN].to_vec()
}

/// Frames held when a store under a kept key ends are held again by the
/// next one, each until `retention` after its PUT; a deleted frame stays
/// deleted.
#[test]
fn a_kept_key_holds_frames_across_a_restart() {
    let path = temp("kept");
    let r = Duration::from_secs(60);
    let t = Instant::now();
    {
        let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
        assert_eq!(l, Loaded { short: Some(0), ..Loaded::default() });
        for i in 1..=3u8 {
            assert_eq!(s.handle("PUT", &id_n(i), &vec![i; FRAME_LEN], t).status, 201);
        }
        assert_eq!(s.handle("DELETE", &id_n(2), &[], t).status, 204);
    }
    let t2 = Instant::now();
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W + 10, t2).unwrap();
    assert_eq!(l, Loaded { held: 2, expired: 0, unopened: 0, short: None });
    assert_eq!((s.len(), s.aged()), (2, 2));
    assert_eq!(s.handle("GET", &id_n(1), &[], t2).body, vec![1; FRAME_LEN]);
    assert_eq!(s.handle("GET", &id_n(3), &[], t2).body, vec![3; FRAME_LEN]);
    assert_eq!(s.handle("GET", &id_n(2), &[], t2).status, 404, "a deleted frame stays deleted");
    assert_eq!(s.handle("PUT", &id_n(1), &vec![9; FRAME_LEN], t2).status, 409, "a held id is still held");
    // the freed slot is used again, under this run's own run id
    assert_eq!(s.handle("PUT", &id_n(4), &vec![4; FRAME_LEN], t2).status, 201);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), (HEADER_LEN + 3 * SLOT_LEN) as u64);
    assert_ne!(slot_bytes(&path, 1)[..16], slot_bytes(&path, 0)[..16], "a new run id after the restart");
    drop(s);
    // a third start opens frames sealed by both earlier runs; retention
    // still counts from each PUT: id 1 (PUT at W) has 40 s left at W + 20,
    // id 4 (PUT at W + 10) has 50 s
    let t3 = Instant::now();
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W + 20, t3).unwrap();
    assert_eq!(l, Loaded { held: 3, expired: 0, unopened: 0, short: None });
    assert_eq!(s.handle("GET", &id_n(3), &[], t3).body, vec![3; FRAME_LEN], "sealed by the first run");
    assert_eq!(s.handle("GET", &id_n(4), &[], t3).body, vec![4; FRAME_LEN], "sealed by the second run");
    assert_eq!(s.handle("GET", &id_n(1), &[], t3 + Duration::from_secs(39)).status, 200);
    assert_eq!(s.handle("GET", &id_n(1), &[], t3 + Duration::from_secs(40)).status, 404);
    assert_eq!(s.handle("GET", &id_n(4), &[], t3 + Duration::from_secs(49)).status, 200);
    assert_eq!(s.handle("GET", &id_n(4), &[], t3 + Duration::from_secs(50)).status, 404);
    assert_eq!(slot_bytes(&path, 0), vec![0; SLOT_LEN], "an expired slot is zeros");
    assert!(s.is_empty());
}

/// A frame whose retention ended while the store was stopped is dropped at
/// start, its slot zeroed; so is one whose PUT is after the wall clock's
/// present. One second short of retention is held.
#[test]
fn frames_expired_while_stopped_are_dropped_at_start() {
    let path = temp("expired-load");
    let r = Duration::from_secs(60);
    let t = Instant::now();
    let fill = || {
        let (s, _) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
        assert_eq!(s.handle("PUT", &id_n(1), &vec![1; FRAME_LEN], t).status, 201);
    };
    fill();
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W + 60, Instant::now()).unwrap();
    assert_eq!(l, Loaded { held: 0, expired: 1, unopened: 0, short: None });
    assert_eq!(s.handle("GET", &id_n(1), &[], Instant::now()).status, 404);
    assert_eq!(slot_bytes(&path, 0), vec![0; SLOT_LEN]);
    drop(s);
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W + 60, Instant::now()).unwrap();
    assert_eq!(l, Loaded::default(), "a zeroed slot is free, not expired again");
    drop(s);

    std::fs::remove_file(&path).unwrap();
    fill();
    let t2 = Instant::now();
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W + 59, t2).unwrap();
    assert_eq!(l, Loaded { held: 1, expired: 0, unopened: 0, short: None });
    assert_eq!(s.handle("GET", &id_n(1), &[], t2).status, 200);
    assert_eq!(s.handle("GET", &id_n(1), &[], t2 + Duration::from_secs(1)).status, 404);
    drop(s);

    std::fs::remove_file(&path).unwrap();
    fill();
    let (_, l) = Store::open_file_at(&path, &KEY, 10, r, W - 1, Instant::now()).unwrap();
    assert_eq!(l, Loaded { held: 0, expired: 1, unopened: 0, short: None }, "a PUT after the present");
}

/// A store file under another key is refused and left as it is.
#[test]
fn another_key_is_refused() {
    let path = temp("wrong-key");
    let t = Instant::now();
    {
        let (s, _) = Store::open_file_at(&path, &KEY, 10, Duration::from_secs(60), W, t).unwrap();
        assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], t).status, 201);
    }
    let before = std::fs::read(&path).unwrap();
    let e = Store::open_file(&path, &[0x43; 32], 10, Duration::from_secs(60)).err().unwrap();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    assert!(e.to_string().contains("another key"), "{e}");
    assert_eq!(std::fs::read(&path).unwrap(), before, "left as it is");
    // the right key still opens it
    let (s, l) = Store::open_file_at(&path, &KEY, 10, Duration::from_secs(60), W, t).unwrap();
    assert_eq!(l.held, 1);
    assert_eq!(s.handle("GET", ID, &[], t).status, 200);
    // a store made with a key held only in memory opens under no kept key
    drop(s);
    Store::with_file(&path, 10, Duration::from_secs(60)).unwrap();
    for k in [KEY, [0; 32], [1; 32]] {
        assert!(Store::open_file(&path, &k, 10, Duration::from_secs(60)).is_err(), "{k:?}");
    }
    // a header alone, under another key, is refused as another key's
    Store::create_file(&path, &KEY, 10, Duration::from_secs(60)).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), HEADER_LEN as u64);
    let e = Store::open_file(&path, &[0x43; 32], 10, Duration::from_secs(60)).err().unwrap();
    assert!(e.to_string().contains("another key"), "{e}");
}

/// PUT times come from the wall clock: a frame PUT through `open_file`
/// is held by a start at the present and expired by one `retention` later.
#[test]
fn put_times_are_wall_clock_seconds() {
    let path = temp("wall");
    let r = Duration::from_secs(60);
    {
        let (s, _) = Store::open_file(&path, &KEY, 10, r).unwrap();
        assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], Instant::now()).status, 201);
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let (_, l) = Store::open_file_at(&path, &KEY, 10, r, now + 1, Instant::now()).unwrap();
    assert_eq!(l, Loaded { held: 1, expired: 0, unopened: 0, short: None });
    let (_, l) = Store::open_file_at(&path, &KEY, 10, r, now + 61, Instant::now()).unwrap();
    assert_eq!(l, Loaded { held: 0, expired: 1, unopened: 0, short: None });
}

/// A changed header is refused; a changed slot is dropped alone; a file
/// that is not a store is refused; trailing bytes short of a slot are cut.
#[test]
fn a_tampered_file_is_refused_or_loses_only_the_changed_slot() {
    let path = temp("tampered");
    let r = Duration::from_secs(60);
    let t = Instant::now();
    {
        let (s, _) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
        for i in 1..=2u8 {
            assert_eq!(s.handle("PUT", &id_n(i), &vec![i; FRAME_LEN], t).status, 201);
        }
    }
    let good = std::fs::read(&path).unwrap();
    for at in [0, 15, 16, 31] {
        let mut b = good.clone();
        b[at] ^= 1;
        std::fs::write(&path, &b).unwrap();
        let e = Store::open_file_at(&path, &KEY, 10, r, W, t).err().unwrap();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "header byte {at}");
        assert_eq!(std::fs::read(&path).unwrap(), b, "header byte {at}: left as it is");
    }
    // one byte in each part of slot 0: run id, nonce, sealed record, tag
    for at in [0, 16, 24, 100, SLOT_LEN - 1] {
        let mut b = good.clone();
        b[HEADER_LEN + at] ^= 0x80;
        std::fs::write(&path, &b).unwrap();
        let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
        assert_eq!(l, Loaded { held: 1, expired: 0, unopened: 1, short: None }, "slot byte {at}");
        assert_eq!(s.handle("GET", &id_n(1), &[], t).status, 404, "slot byte {at}");
        assert_eq!(s.handle("GET", &id_n(2), &[], t).body, vec![2; FRAME_LEN], "slot byte {at}");
        assert_eq!(slot_bytes(&path, 0), vec![0; SLOT_LEN], "slot byte {at}: zeroed");
    }
    // slots moved to each other's place do not open there
    let h = HEADER_LEN;
    std::fs::write(&path, [&good[..h], &good[h + SLOT_LEN..], &good[h..h + SLOT_LEN]].concat()).unwrap();
    let (_, l) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
    assert_eq!(l, Loaded { held: 0, expired: 0, unopened: 2, short: None });
    // a torn last slot is cut; the whole ones before it still load
    let mut b = good.clone();
    b.extend_from_slice(&[7u8; 100]);
    std::fs::write(&path, &b).unwrap();
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
    assert_eq!(l, Loaded { held: 2, expired: 0, unopened: 0, short: None });
    assert_eq!(std::fs::metadata(&path).unwrap().len(), good.len() as u64);
    assert_eq!(s.handle("PUT", &id_n(3), &vec![3; FRAME_LEN], t).status, 201);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), (good.len() + SLOT_LEN) as u64, "a slot past the cut");
    drop(s);
    // a torn slot one byte short of whole is cut too
    let mut b = good.clone();
    b.extend_from_slice(&vec![7u8; SLOT_LEN - 1]);
    std::fs::write(&path, &b).unwrap();
    let (_, l) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
    assert_eq!(l, Loaded { held: 2, expired: 0, unopened: 0, short: None });
    assert_eq!(std::fs::metadata(&path).unwrap().len(), good.len() as u64);
    // files that are not a store
    for junk in [&b"abcde"[..], &[0u8; 5][..], &[b'x'; HEADER_LEN + SLOT_LEN][..], &b"zeconnect-store2................"[..]] {
        std::fs::write(&path, junk).unwrap();
        let e = Store::open_file_at(&path, &KEY, 10, r, W, t).err().unwrap();
        assert!(e.to_string().contains("not a zeconnect store file"), "{e}");
        assert_eq!(std::fs::read(&path).unwrap(), junk, "left as it is");
    }
}

/// A missing file, an empty one, or the first bytes of this key's header
/// (a start stopped while writing it) begin an empty store, which reports
/// how short the file was; a whole header does not.
#[test]
fn an_honest_empty_start() {
    use std::os::unix::fs::PermissionsExt;
    let path = temp("empty-start");
    let t = Instant::now();
    let r = Duration::from_secs(60);
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
    assert_eq!((l, s.len()), (Loaded { short: Some(0), ..Loaded::default() }, 0), "a missing file");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let header = std::fs::read(&path).unwrap();
    assert_eq!(header.len(), HEADER_LEN);
    assert_eq!(&header[..16], b"zeconnect-store1");
    drop(s);
    for n in [0, 1, 16, HEADER_LEN - 1, HEADER_LEN] {
        std::fs::write(&path, &header[..n]).unwrap();
        let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
        assert_eq!(l, Loaded { short: (n < HEADER_LEN).then_some(n), ..Loaded::default() }, "{n} bytes");
        assert_eq!(std::fs::read(&path).unwrap(), header, "{n} bytes: the header is whole");
        assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], t).status, 201, "{n} bytes");
    }
    // the header depends only on the key: create_file writes the same one
    Store::create_file(&path, &KEY, 10, r).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), header);
    assert!(Store::open_file(path.parent().unwrap(), &KEY, 10, r).is_err(), "a directory");
}

/// A deleted frame's slot is zeros at once: a reader of the key and the
/// file learns nothing of it.
#[test]
fn delete_zeroes_the_slot() {
    let path = temp("delete-zero");
    let t = Instant::now();
    let (s, _) = Store::open_file_at(&path, &KEY, 10, Duration::from_secs(60), W, t).unwrap();
    assert_eq!(s.handle("PUT", ID, &vec![1; FRAME_LEN], t).status, 201);
    assert_ne!(slot_bytes(&path, 0), vec![0; SLOT_LEN]);
    assert_eq!(s.handle("DELETE", ID, &[], t).status, 204);
    assert_eq!(slot_bytes(&path, 0), vec![0; SLOT_LEN]);
}

/// Two records of one id (a file spliced from an older copy) load as the
/// later PUT; a slot rolled back to an older record of its own id, while
/// running, does not open.
#[test]
fn an_older_record_of_a_held_id_is_not_served() {
    let path = temp("rollback");
    let r = Duration::from_secs(60);
    let t = Instant::now();
    let (s, _) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
    let x = id_n(1);
    assert_eq!(s.handle("PUT", &x, &vec![1; FRAME_LEN], t).status, 201); // slot 0
    assert_eq!(s.handle("PUT", &id_n(2), &vec![2; FRAME_LEN], t).status, 201); // slot 1
    let old = std::fs::read(&path).unwrap();
    assert_eq!(s.handle("DELETE", &x, &[], t).status, 204);
    assert_eq!(s.handle("DELETE", &id_n(2), &[], t).status, 204);
    let later = t + Duration::from_secs(5);
    assert_eq!(s.handle("PUT", &x, &vec![5; FRAME_LEN], later).status, 201); // slot 1, freed last
    drop(s);
    let now = std::fs::read(&path).unwrap();
    let h = HEADER_LEN;
    std::fs::write(&path, [&now[..h], &old[h..h + SLOT_LEN], &now[h + SLOT_LEN..]].concat()).unwrap();
    let (s, l) = Store::open_file_at(&path, &KEY, 10, r, W + 6, Instant::now()).unwrap();
    assert_eq!(l, Loaded { held: 1, expired: 0, unopened: 1, short: None });
    assert_eq!((s.len(), s.aged()), (1, 1));
    assert_eq!(s.handle("GET", &x, &[], Instant::now()).body, vec![5; FRAME_LEN]);
    assert_eq!(slot_bytes(&path, 0), vec![0; SLOT_LEN]);
    drop(s);

    // while running: the slot is put back to the record it held before
    let path = temp("rollback-live");
    let (s, _) = Store::open_file_at(&path, &KEY, 10, r, W, t).unwrap();
    assert_eq!(s.handle("PUT", &x, &vec![1; FRAME_LEN], t).status, 201);
    let first = slot_bytes(&path, 0);
    assert_eq!(s.handle("DELETE", &x, &[], t).status, 204);
    assert_eq!(s.handle("PUT", &x, &vec![2; FRAME_LEN], t).status, 201);
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    use std::os::unix::fs::FileExt;
    f.write_all_at(&first, HEADER_LEN as u64).unwrap();
    assert_eq!(s.handle("GET", &x, &[], t).status, 500);
}
