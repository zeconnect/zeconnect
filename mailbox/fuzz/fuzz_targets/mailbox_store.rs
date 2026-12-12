//! Store::handle (§3) on a script of requests over a few ids, against a
//! model: PUT stores one 4096-byte frame under an empty id (201), refuses
//! a held id (409), a wrong length (400) and a full store (503); GET
//! returns the frame (200) or 404; DELETE answers 204; a frame is gone
//! `retention` after its PUT; any other method is 405, any other path 404.
#![no_main]
use std::collections::HashMap;
use std::time::{Duration, Instant};
use libfuzzer_sys::fuzz_target;
use zeconnect_mailbox::{FRAME_LEN, Store};

const MAX: usize = 3;
const RETENTION: Duration = Duration::from_secs(100);

fuzz_target!(|data: &[u8]| {
    let store = Store::new(MAX, RETENTION);
    let mut model: HashMap<u8, (Vec<u8>, Duration)> = HashMap::new();
    let t0 = Instant::now();
    let mut t = Duration::ZERO;
    let mut it = data.chunks(3);
    while let Some(&[op, idb, arg]) = it.next() {
        t += Duration::from_secs(u64::from(arg) % 64);
        let id = idb % 5;
        let path = if op & 0x80 != 0 { format!("/m/{:032x}", id) } else { format!("/m/{:031x}", id) };
        let method = ["PUT", "GET", "DELETE", "POST"][(op & 3) as usize];
        let len = match (op >> 2) & 3 {
            0 => FRAME_LEN,
            1 => FRAME_LEN - 1,
            2 => FRAME_LEN + 1,
            _ => 0,
        };
        let body = vec![arg; len];
        let a = store.handle(method, &path, &body, t0 + t);
        if op & 0x80 != 0 && method != "POST" {
            // the store drops expired frames on a PUT, GET or DELETE to a valid path
            model.retain(|_, (_, at)| t.saturating_sub(*at) < RETENTION);
        }
        let want = if op & 0x80 == 0 {
            (404, Vec::new())
        } else {
            match method {
                "PUT" if len != FRAME_LEN => (400, Vec::new()),
                "PUT" if model.contains_key(&id) => (409, Vec::new()),
                "PUT" if model.len() >= MAX => (503, Vec::new()),
                "PUT" => {
                    model.insert(id, (body.clone(), t));
                    (201, Vec::new())
                }
                "GET" => match model.get(&id) {
                    Some((f, _)) => (200, f.clone()),
                    None => (404, Vec::new()),
                },
                "DELETE" => {
                    model.remove(&id);
                    (204, Vec::new())
                }
                _ => (405, Vec::new()),
            }
        };
        assert_eq!((a.status, a.body), want, "{method} {path} at {t:?}");
        assert_eq!(store.len(), model.len());
    }
});
