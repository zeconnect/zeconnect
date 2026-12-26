//! Mailbox directory for zeconnect (docs/CONNECT.md §3, §3.1).
//!
//! `Store::handle` is the directory: `PUT /m/{32 lowercase hex}` stores
//! exactly one 4096-byte frame under an id that holds none; `GET /m/{id}`
//! returns the frame and leaves it in place; `DELETE /m/{id}` removes it and
//! answers 204 whether or not the id held a frame. A frame not deleted is
//! dropped `retention` after its PUT.
//!
//! Frames are kept in slots, in memory or in one file. Each slot holds one
//! record, the id, the PUT time and the frame, sealed with
//! ChaCha20-Poly1305 (layout at [`SLOT_LEN`]); a slot freed by DELETE or
//! expiry is overwritten with zeros. The index from id to slot is in memory.
//!
//! - [`Store::new`] and [`Store::with_file`] seal under a key made at start
//!   and held only in memory: after the process ends nothing in the file
//!   opens, and a new start empties it.
//! - [`Store::open_file`] seals under a key the caller keeps (the binary's
//!   `--store-key-file`) and loads the file at start: frames held when the
//!   process ended are held again, each until `retention` after its PUT.
//!   Whoever reads both the key and the file learns what the running
//!   directory holds: the held ids, each one's PUT second, and the frames,
//!   which stay sealed by the session (§3). Freed slots are zeros.
//!
//! Over HTTP the directory is reached only through its Oblivious HTTP
//! gateway at `/.well-known/ohttp-gateway` (RFC 9458, RFC 9540): GET serves
//! the key configuration, POST takes an encapsulated mailbox request that an
//! Oblivious HTTP relay run by another party forwards. The directory keeps
//! no logs and no client addresses.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeconnect::crypto::{Entropy, OsEntropy, TAG_LEN, hkdf, open, seal};
use zeconnect::ohttp;
use zeroize::Zeroizing;

pub mod http;

pub const FRAME_LEN: usize = 4096;
/// Default retention of a frame that is never deleted (§3): 14 days, the
/// re-send interval of an outstanding RekeyOffer (§5.3).
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(14 * 24 * 3600);
/// Longest retention a store keeps: 2^32 seconds, about 136 years. A longer
/// one given is held to this.
pub const MAX_RETENTION: Duration = Duration::from_secs(1 << 32);
/// A record before sealing: id (16), PUT time in UNIX seconds (u64
/// big-endian), frame.
const RECORD_LEN: usize = 16 + 8 + FRAME_LEN;
/// Bytes of one slot: run id (16), nonce n (u64 big-endian), then the
/// record sealed under the run's key with nonce n and the slot number
/// (u32 big-endian) as associated data. All zeros is a free slot.
pub const SLOT_LEN: usize = 16 + 8 + RECORD_LEN + TAG_LEN;
/// A store file begins with `MAGIC` and the 16-byte check value of its
/// key; slot `i` follows at byte `HEADER_LEN + i * SLOT_LEN`.
pub const HEADER_LEN: usize = 32;
const MAGIC: &[u8; 16] = b"zeconnect-store1";
/// The most frames a store holds: slot numbers are `u32`.
pub const MAX_FRAMES: usize = u32::MAX as usize;

/// The header of a store file sealed under `key`.
fn header(key: &[u8; 32]) -> [u8; HEADER_LEN] {
    let check = hkdf::<16>(b"", key, b"zeconnect/v1/store/check");
    let mut h = [0u8; HEADER_LEN];
    h[..16].copy_from_slice(MAGIC);
    h[16..].copy_from_slice(&check[..]);
    h
}

/// The key one run seals its slots under. Each start draws a new run id,
/// so a nonce counter that starts again at zero never repeats a (key,
/// nonce) pair.
fn run_key(key: &[u8; 32], run: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    hkdf(run, key, b"zeconnect/v1/store/slot")
}

fn bad_data(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}

/// Where sealed slots are kept, by slot number.
enum Slots {
    Memory(Vec<Vec<u8>>),
    /// Slot `i` at byte `HEADER_LEN + i * SLOT_LEN`.
    File(std::fs::File),
}

fn offset(slot: u32) -> u64 {
    HEADER_LEN as u64 + u64::from(slot) * SLOT_LEN as u64
}

impl Slots {
    fn write(&mut self, slot: u32, sealed: &[u8]) -> io::Result<()> {
        match self {
            Slots::Memory(v) => {
                let i = slot as usize;
                if i == v.len() {
                    v.push(sealed.to_vec());
                } else {
                    v[i] = sealed.to_vec();
                }
                Ok(())
            }
            // On disk before the PUT is answered 201.
            Slots::File(f) => f.write_all_at(sealed, offset(slot)).and_then(|_| f.sync_data()),
        }
    }

    fn read(&self, slot: u32) -> io::Result<Vec<u8>> {
        match self {
            Slots::Memory(v) => Ok(v[slot as usize].clone()),
            Slots::File(f) => {
                let mut b = vec![0u8; SLOT_LEN];
                f.read_exact_at(&mut b, offset(slot))?;
                Ok(b)
            }
        }
    }

    /// Overwrites a slot with zeros: what it held no longer opens.
    fn clear(&mut self, slot: u32) -> io::Result<()> {
        self.write(slot, &[0u8; SLOT_LEN])
    }
}

/// A held frame: its slot, the run and nonce it was sealed with, and when
/// it expires.
#[derive(Clone, Copy)]
struct Held {
    slot: u32,
    run: [u8; 16],
    n: u64,
    until: Instant,
}

struct Inner {
    held: HashMap<[u8; 16], Held>,
    /// Held frames by (expiry, slot): the first expires first.
    by_age: BTreeMap<(Instant, u32), [u8; 16]>,
    free: Vec<u32>,
    /// Slots ever used; the next new one.
    used: u32,
    /// Frames sealed so far in this run: the next nonce, never reused
    /// under the run's key.
    sealed: u64,
    slots: Slots,
}

pub struct Store {
    inner: Mutex<Inner>,
    key: Zeroizing<[u8; 32]>,
    run: [u8; 16],
    run_key: Zeroizing<[u8; 32]>,
    max_frames: usize,
    retention: Duration,
    /// `t0` is the instant at which the wall clock read `w0` UNIX seconds;
    /// a PUT at `now` is recorded as `w0 + (now - t0)` seconds.
    t0: Instant,
    w0: u64,
}

/// What [`Store::open_file`] found in the file.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Loaded {
    /// Frames held again.
    pub held: usize,
    /// Frames `retention` or more after their PUT, or PUT after the wall
    /// clock's present: dropped.
    pub expired: usize,
    /// Slots that did not open under the key, or a second record of an id
    /// held in a later one: dropped.
    pub unopened: usize,
    /// The file's length when it was shorter than a header, 0 for a missing
    /// or empty file: the store starts empty, and frames the file held
    /// before it was cut are lost.
    pub short: Option<usize>,
}

/// Status code and body of an answer.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
}

fn answer(status: u16) -> Answer {
    Answer { status, body: Vec::new() }
}

/// Parses `/m/` followed by exactly 32 lowercase hex digits.
pub fn parse_path(path: &str) -> Option<[u8; 16]> {
    let hex = path.strip_prefix("/m/")?;
    if hex.len() != 32 || !hex.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(id)
}

fn wall_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn random_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    OsEntropy.fill(&mut *key);
    key
}

/// Opens `path` for reading and writing, created with mode 0600.
fn open_rw(path: &Path, truncate: bool) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(truncate).mode(0o600).open(path)
}

impl Store {
    /// A store of at most `max_frames` (capped at `MAX_FRAMES`) in memory.
    pub fn new(max_frames: usize, retention: Duration) -> Self {
        Self::build(Slots::Memory(Vec::new()), random_key(), max_frames, retention, Instant::now(), wall_now())
    }

    /// A store of at most `max_frames` (capped at `MAX_FRAMES`) whose
    /// frames are kept in the file at `path`, created with mode 0600 and
    /// emptied, under a key held only in memory: what an earlier run left
    /// there no longer opens, and nothing this run writes opens after it.
    pub fn with_file(path: &Path, max_frames: usize, retention: Duration) -> io::Result<Self> {
        Self::create_file(path, &random_key(), max_frames, retention)
    }

    /// [`Store::with_file`] under `key`: the file is emptied and begins a
    /// store that [`Store::open_file`] with the same key loads.
    pub fn create_file(path: &Path, key: &[u8; 32], max_frames: usize, retention: Duration) -> io::Result<Self> {
        let f = open_rw(path, true)?;
        f.write_all_at(&header(key), 0)?;
        f.sync_all()?;
        Ok(Self::build(Slots::File(f), Zeroizing::new(*key), max_frames, retention, Instant::now(), wall_now()))
    }

    /// [`Store::with_file`] over a file already open, as it is.
    #[doc(hidden)]
    pub fn with_open_file(f: std::fs::File, max_frames: usize, retention: Duration) -> Self {
        Self::build(Slots::File(f), random_key(), max_frames, retention, Instant::now(), wall_now())
    }

    /// A store of at most `max_frames` (capped at `MAX_FRAMES`) kept in the
    /// file at `path` under `key`, holding again every frame the file holds
    /// that is less than `retention` after its PUT.
    ///
    /// A missing or empty file is created (mode 0600) and the store starts
    /// empty; so does a file holding only the first bytes of this key's
    /// header, as a start stopped while writing it leaves. A store cut to
    /// that length looks the same, so [`Loaded::short`] reports it. A file whose
    /// header is not this key's is refused (`InvalidData`) and left as it
    /// is: it is another key's store, or not a store. Inside a store with
    /// the right header, a slot that does not open, or holds an expired
    /// frame, or a second record of an id, is overwritten with zeros and
    /// counted in [`Loaded`]; trailing bytes short of a slot are cut. A
    /// slot torn by a power loss and one changed by someone who can write
    /// the file look the same, and either costs only that slot.
    pub fn open_file(path: &Path, key: &[u8; 32], max_frames: usize, retention: Duration) -> io::Result<(Self, Loaded)> {
        Self::open_file_at(path, key, max_frames, retention, wall_now(), Instant::now())
    }

    /// [`Store::open_file`] with the wall clock reading `wall` UNIX seconds
    /// at `now`.
    #[doc(hidden)]
    pub fn open_file_at(
        path: &Path,
        key: &[u8; 32],
        max_frames: usize,
        retention: Duration,
        wall: u64,
        now: Instant,
    ) -> io::Result<(Self, Loaded)> {
        let f = open_rw(path, false)?;
        let len = f.metadata()?.len();
        let want = header(key);
        let retention = retention.min(MAX_RETENTION);
        let mut held: HashMap<[u8; 16], Held> = HashMap::new();
        let mut by_age: BTreeMap<(Instant, u32), [u8; 16]> = BTreeMap::new();
        let mut free = Vec::new();
        let mut loaded = Loaded::default();
        let mut used = 0u32;
        if len < HEADER_LEN as u64 {
            let mut b = vec![0u8; len as usize];
            f.read_exact_at(&mut b, 0)?;
            if b[..] != want[..b.len()] {
                return Err(bad_data("not a zeconnect store file"));
            }
            f.write_all_at(&want, 0)?;
            f.sync_all()?;
            loaded.short = Some(b.len());
        } else {
            let mut b = [0u8; HEADER_LEN];
            f.read_exact_at(&mut b, 0)?;
            if b[..16] != MAGIC[..] {
                return Err(bad_data("not a zeconnect store file"));
            }
            if b != want {
                return Err(bad_data("the store file was written under another key"));
            }
            let n_slots = (len - HEADER_LEN as u64) / SLOT_LEN as u64;
            used = u32::try_from(n_slots).map_err(|_| bad_data("the store file holds more than MAX_FRAMES slots"))?;
            if offset(used) != len {
                f.set_len(offset(used))?;
            }
            let mut keys: HashMap<[u8; 16], Zeroizing<[u8; 32]>> = HashMap::new();
            let mut slot = vec![0u8; SLOT_LEN];
            for i in 0..used {
                f.read_exact_at(&mut slot, offset(i))?;
                if slot.iter().all(|&b| b == 0) {
                    free.push(i);
                    continue;
                }
                let run: [u8; 16] = slot[..16].try_into().unwrap();
                let n = u64::from_be_bytes(slot[16..24].try_into().unwrap());
                let k = keys.entry(run).or_insert_with(|| run_key(key, &run));
                let Ok(rec) = open(k, n, &i.to_be_bytes(), &slot[24..]) else {
                    loaded.unopened += 1;
                    f.write_all_at(&[0u8; SLOT_LEN], offset(i))?;
                    free.push(i);
                    continue;
                };
                let id: [u8; 16] = rec[..16].try_into().unwrap();
                let put = u64::from_be_bytes(rec[16..24].try_into().unwrap());
                let age = wall.checked_sub(put).map(Duration::from_secs);
                let Some(left) = age.and_then(|a| retention.checked_sub(a)).filter(|l| !l.is_zero()) else {
                    loaded.expired += 1;
                    f.write_all_at(&[0u8; SLOT_LEN], offset(i))?;
                    free.push(i);
                    continue;
                };
                let until = now + left;
                if let Some(prev) = held.get(&id).copied() {
                    // Keep the later PUT, that is the later expiry; the
                    // other record is dropped.
                    let this = Held { slot: i, run, n, until };
                    let (keep, drop) = if until > prev.until { (this, prev) } else { (prev, this) };
                    loaded.unopened += 1;
                    f.write_all_at(&[0u8; SLOT_LEN], offset(drop.slot))?;
                    free.push(drop.slot);
                    by_age.remove(&(drop.until, drop.slot));
                    held.insert(id, keep);
                    by_age.insert((keep.until, keep.slot), id);
                    continue;
                }
                held.insert(id, Held { slot: i, run, n, until });
                by_age.insert((until, i), id);
            }
        }
        loaded.held = held.len();
        free.sort_unstable_by(|a, b| b.cmp(a));
        let mut s = Self::build(Slots::File(f), Zeroizing::new(*key), max_frames, retention, now, wall);
        let st = s.inner.get_mut().unwrap();
        (st.held, st.by_age, st.free, st.used) = (held, by_age, free, used);
        Ok((s, loaded))
    }

    fn build(slots: Slots, key: Zeroizing<[u8; 32]>, max_frames: usize, retention: Duration, t0: Instant, w0: u64) -> Self {
        let mut run = [0u8; 16];
        OsEntropy.fill(&mut run);
        let run_key = run_key(&key, &run);
        let inner =
            Inner { held: HashMap::new(), by_age: BTreeMap::new(), free: Vec::new(), used: 0, sealed: 0, slots };
        Store {
            inner: Mutex::new(inner),
            key,
            run,
            run_key,
            max_frames: max_frames.min(MAX_FRAMES),
            retention: retention.min(MAX_RETENTION),
            t0,
            w0,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Handles one request. `body` is at most `FRAME_LEN + 1` bytes read.
    pub fn handle(&self, method: &str, path: &str, body: &[u8], now: Instant) -> Answer {
        let Some(id) = parse_path(path) else { return answer(404) };
        let op = match method {
            "PUT" => ohttp::Op::Put,
            "GET" => ohttp::Op::Get,
            "DELETE" => ohttp::Op::Delete,
            _ => return answer(405),
        };
        self.handle_op(op, &id, body, now)
    }

    /// The frame held in `h`, if its slot opens. A run seals each nonce
    /// once, so the slot, run and nonce in `h` open only the record PUT
    /// for this id; an older record in the slot does not open.
    fn read_held(&self, slots: &Slots, h: Held) -> Option<Vec<u8>> {
        let c = slots.read(h.slot).ok()?;
        let derived;
        let k: &[u8; 32] = if h.run == self.run {
            &self.run_key
        } else {
            derived = run_key(&self.key, &h.run);
            &derived
        };
        let rec = open(k, h.n, &h.slot.to_be_bytes(), &c[24..]).ok()?;
        Some(rec[24..].to_vec())
    }

    /// Handles one mailbox operation on `id`. A slot that cannot be written
    /// answers 503 and one that cannot be read or opened 500; the frame is
    /// then neither stored nor dropped.
    pub fn handle_op(&self, op: ohttp::Op, id: &[u8; 16], body: &[u8], now: Instant) -> Answer {
        let mut g = self.inner.lock().unwrap();
        let st = &mut *g;
        // Expire frames whose expiry is at or before `now`. A slot that
        // cannot be cleared is not used again.
        while let Some((&(until, slot), &old)) = st.by_age.first_key_value() {
            if now < until {
                break;
            }
            st.by_age.remove(&(until, slot));
            st.held.remove(&old);
            if st.slots.clear(slot).is_ok() {
                st.free.push(slot);
            }
        }
        match op {
            ohttp::Op::Put => {
                if body.len() != FRAME_LEN {
                    return answer(400);
                }
                if st.held.contains_key(id) {
                    return answer(409);
                }
                if st.held.len() >= self.max_frames {
                    return answer(503);
                }
                // The slot is taken only once its write has succeeded.
                let slot = st.free.last().copied().unwrap_or(st.used);
                let n = st.sealed;
                st.sealed += 1;
                let put = self.w0 + now.saturating_duration_since(self.t0).as_secs();
                let mut rec = Vec::with_capacity(RECORD_LEN);
                rec.extend_from_slice(id);
                rec.extend_from_slice(&put.to_be_bytes());
                rec.extend_from_slice(body);
                let mut sealed = Vec::with_capacity(SLOT_LEN);
                sealed.extend_from_slice(&self.run);
                sealed.extend_from_slice(&n.to_be_bytes());
                sealed.extend_from_slice(&seal(&self.run_key, n, &slot.to_be_bytes(), &rec));
                if st.slots.write(slot, &sealed).is_err() {
                    return answer(503);
                }
                if st.free.pop().is_none() {
                    st.used += 1;
                }
                let until = now + self.retention;
                st.held.insert(*id, Held { slot, run: self.run, n, until });
                st.by_age.insert((until, slot), *id);
                answer(201)
            }
            ohttp::Op::Get => {
                let Some(h) = st.held.get(id).copied() else { return answer(404) };
                match self.read_held(&st.slots, h) {
                    Some(frame) => Answer { status: 200, body: frame },
                    None => answer(500),
                }
            }
            ohttp::Op::Delete => {
                if let Some(h) = st.held.get(id).copied() {
                    if st.slots.clear(h.slot).is_err() {
                        return answer(503);
                    }
                    st.held.remove(id);
                    st.by_age.remove(&(h.until, h.slot));
                    st.free.push(h.slot);
                }
                answer(204)
            }
        }
    }

    /// Entries in the age order; equals [`Store::len`] at every step.
    #[doc(hidden)]
    pub fn aged(&self) -> usize {
        self.inner.lock().unwrap().by_age.len()
    }
}

/// An answer on the wire: status, content type and body.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpAnswer {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

fn plain(status: u16) -> HttpAnswer {
    HttpAnswer { status, content_type: "text/plain", body: Vec::new() }
}

/// RFC 9458 §5.3 problem type for a request under another key configuration.
const KEY_PROBLEM: &str =
    r#"{"type":"https://iana.org/assignments/http-problem-types#ohttp-key","title":"key configuration unknown"}"#;

/// The query a relay asks a gateway's accepted purposes with (§3.1).
const PURPOSES_QUERY: &str = "?allowed_purposes";

/// The purpose a relay lists to forward zeconnect requests (§3.1).
pub const PURPOSE: &str = "zeconnect 6b30e43e-cb0b-43c4-a904-02f6da7ea6f5";

/// The purposes this gateway accepts from any relay: u16 number of entries,
/// then each entry as u8 length and bytes (§3.1).
fn allowed_purposes() -> Vec<u8> {
    let mut b = vec![0, 1, PURPOSE.len() as u8];
    b.extend_from_slice(PURPOSE.as_bytes());
    b
}

/// Whether `path` is the gateway's path with the purposes query.
fn asks_purposes(path: &str) -> bool {
    path.strip_prefix(ohttp::GATEWAY_PATH) == Some(PURPOSES_QUERY)
}

/// Longest request body read: one encapsulated request and one byte more.
pub const MAX_BODY: usize = ohttp::ENC_REQUEST_LEN + 1;

/// Handles one HTTP request to the gateway. `content_type` is the request's
/// Content-Type, if any; `body` is at most `MAX_BODY` bytes read.
#[allow(clippy::too_many_arguments)]
pub fn handle_http(
    store: &Store,
    gateway: &ohttp::Gateway,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
    now: Instant,
    entropy: &mut impl Entropy,
) -> HttpAnswer {
    if method == "GET" && asks_purposes(path) {
        return HttpAnswer { status: 200, content_type: "application/x-ohttp-allowed-purposes", body: allowed_purposes() };
    }
    if path != ohttp::GATEWAY_PATH {
        return plain(404);
    }
    match method {
        "GET" => HttpAnswer { status: 200, content_type: "application/ohttp-keys", body: gateway.keys().to_vec() },
        "POST" => {
            // Media types compare case-insensitively; parameters are ignored (RFC 9110 §8.3.1).
            let is_req = content_type
                .and_then(|c| c.split(';').next())
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("message/ohttp-req"));
            if !is_req {
                return plain(415);
            }
            let (inner, sealer) = match gateway.open(body) {
                Ok(v) => v,
                Err(zeconnect::Error::BadKey) => {
                    return HttpAnswer {
                        status: 400,
                        content_type: "application/problem+json",
                        body: KEY_PROBLEM.as_bytes().to_vec(),
                    };
                }
                Err(_) => return plain(400),
            };
            let a = match inner {
                Ok(req) => store.handle_op(req.op, &req.id, &req.frame, now),
                Err(_) => answer(400),
            };
            match sealer.seal_mailbox(a.status, &a.body, entropy) {
                Ok(sealed) => HttpAnswer { status: 200, content_type: "message/ohttp-res", body: sealed },
                Err(_) => plain(500),
            }
        }
        _ => plain(405),
    }
}

/// The request field an OHTTP relay sends its key in: 64 lowercase hex
/// digits of the 32-byte key the mailbox was started with (`serve_admitting`).
pub const RELAY_KEY_FIELD: &str = "zeconnect-relay-key";

/// Whether `presented` is the hex of `key`, compared in time independent of
/// where they differ.
pub fn relay_key_matches(key: &[u8; 32], presented: Option<&str>) -> bool {
    let Some(p) = presented else { return false };
    let p = p.as_bytes();
    if p.len() != 64 {
        return false;
    }
    let mut diff = 0u8;
    for (i, k) in key.iter().enumerate() {
        let hi = b"0123456789abcdef"[usize::from(k >> 4)];
        let lo = b"0123456789abcdef"[usize::from(k & 15)];
        diff |= (p[2 * i] ^ hi) | (p[2 * i + 1] ^ lo);
    }
    diff == 0
}

/// Serves `store` behind `gateway` on `listener` until the process ends,
/// within `limits` (`http`), taking a POST from anyone.
pub fn serve(
    listener: std::net::TcpListener,
    limits: http::Limits,
    store: std::sync::Arc<Store>,
    gateway: std::sync::Arc<ohttp::Gateway>,
) -> std::io::Result<()> {
    serve_admitting(listener, limits, store, gateway, None)
}

/// As `serve`; with `relay_key`, a POST is answered 403 unless it carries
/// that key in `RELAY_KEY_FIELD`, so only the relay reaches the store. A GET
/// of the key configuration is answered to anybody, and one of the allowed
/// purposes 404, since the gateway is not open to every relay
/// (docs/CONNECT.md §3.1).
pub fn serve_admitting(
    listener: std::net::TcpListener,
    limits: http::Limits,
    store: std::sync::Arc<Store>,
    gateway: std::sync::Arc<ohttp::Gateway>,
    relay_key: Option<[u8; 32]>,
) -> std::io::Result<()> {
    http::run(listener, limits, MAX_BODY, move |r: http::Req| {
        let a = match relay_key {
            Some(k) if r.method == "POST" && !relay_key_matches(&k, r.relay_key.as_deref()) => plain(403),
            Some(_) if asks_purposes(&r.path) => plain(404),
            _ => handle_http(&store, &gateway, &r.method, &r.path, r.content_type.as_deref(), &r.body, Instant::now(), &mut OsEntropy),
        };
        async move { a }
    })
}
