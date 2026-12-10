use std::time::{Duration, Instant};
mod support;

use zeconnect::ohttp::Op;
use zeconnect_mailbox::{Answer, DEFAULT_RETENTION, FRAME_LEN, SLOT_LEN, Store, parse_path};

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
    assert_eq!(disk.len(), 2 * SLOT_LEN);
    assert!(!disk.windows(64).any(|w| w == &frame[..64]), "the frame is not in the file");
    let id = parse_path(ID).unwrap();
    assert!(!disk.windows(16).any(|w| w == id), "the id is not in the file");
    // a freed slot is taken by the next PUT; both frames still read back
    assert_eq!(s.handle("DELETE", ID, &[], t).status, 204);
    let third = "/m/0000000000000000000000000000abcd";
    assert_eq!(s.handle("PUT", third, &vec![5; FRAME_LEN], t).status, 201);
    assert_eq!(std::fs::read(&path).unwrap().len(), 2 * SLOT_LEN, "no new slot");
    assert_eq!(s.handle("GET", other, &[], t).body, vec![9; FRAME_LEN]);
    assert_eq!(s.handle("GET", third, &[], t).body, vec![5; FRAME_LEN]);
    // expiry frees slots too
    let later = t + Duration::from_secs(60);
    for i in 0..2u8 {
        assert_eq!(s.handle("PUT", &format!("/m/{:032x}", 100 + i), &vec![i; FRAME_LEN], later).status, 201);
    }
    assert_eq!(std::fs::read(&path).unwrap().len(), 2 * SLOT_LEN, "expired slots reused");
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
    assert_eq!(std::fs::metadata(&path).unwrap().len(), SLOT_LEN as u64);
    let s = Store::with_file(&path, 10, Duration::from_secs(60)).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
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
    let swapped = [&b[SLOT_LEN..], &b[..SLOT_LEN]].concat();
    std::fs::write(&path, swapped).unwrap();
    assert_eq!(s.handle("GET", ID, &[], t).status, 500);
    assert_eq!(s.handle("GET", other, &[], t).status, 500);

    let ro = std::fs::File::open(&path).unwrap();
    let s = Store::with_open_file(ro, 10, Duration::from_secs(60));
    assert_eq!(s.handle("PUT", ID, &vec![3; FRAME_LEN], t).status, 503);
    assert_eq!((s.len(), s.aged()), (0, 0));
    assert_eq!(s.handle("GET", ID, &[], t).status, 404);
}
