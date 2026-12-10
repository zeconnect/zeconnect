//! Mailbox directory for zeconnect (docs/CONNECT.md §3, §3.1).
//!
//! `Store::handle` is the directory: `PUT /m/{32 lowercase hex}` stores
//! exactly one 4096-byte frame under an id that holds none; `GET /m/{id}`
//! returns the frame and leaves it in place; `DELETE /m/{id}` removes it and
//! answers 204 whether or not the id held a frame. A frame not deleted is
//! dropped `retention` after its PUT.
//!
//! Frames are kept in slots, in memory or in one file (`Store::with_file`),
//! sealed with ChaCha20-Poly1305 under a key made at start and held only in
//! memory; the index from id to slot is in memory too. A file therefore
//! adds room and nothing readable: after the process ends, nothing in it
//! opens, and a new start empties it.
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
use std::time::{Duration, Instant};

use zeconnect::crypto::{Entropy, OsEntropy, TAG_LEN, open, seal};
use zeconnect::ohttp;
use zeroize::Zeroizing;

pub mod http;

pub const FRAME_LEN: usize = 4096;
/// Default retention of a frame that is never deleted (§3): 14 days, the
/// re-send interval of an outstanding RekeyOffer (§5.3).
pub const DEFAULT_RETENTION: Duration = Duration::from_secs(14 * 24 * 3600);
/// Bytes of one slot: a sealed frame.
pub const SLOT_LEN: usize = FRAME_LEN + TAG_LEN;
/// The most frames a store holds: slot numbers are `u32`.
pub const MAX_FRAMES: usize = u32::MAX as usize;

/// Where sealed frames are kept, by slot number.
enum Slots {
    Memory(Vec<Vec<u8>>),
    /// Slot `i` at byte `i * SLOT_LEN`.
    File(std::fs::File),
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
            Slots::File(f) => f.write_all_at(sealed, u64::from(slot) * SLOT_LEN as u64),
        }
    }

    fn read(&self, slot: u32) -> io::Result<Vec<u8>> {
        match self {
            Slots::Memory(v) => Ok(v[slot as usize].clone()),
            Slots::File(f) => {
                let mut b = vec![0u8; SLOT_LEN];
                f.read_exact_at(&mut b, u64::from(slot) * SLOT_LEN as u64)?;
                Ok(b)
            }
        }
    }
}

/// A held frame: its slot, the nonce it was sealed with, its PUT time.
/// Each frame has its own nonce, kept only here: what any other slot holds
/// does not open under it.
#[derive(Clone, Copy)]
struct Held {
    slot: u32,
    n: u64,
    at: Instant,
}

struct Inner {
    held: HashMap<[u8; 16], Held>,
    /// Held frames by (PUT time, nonce): the oldest expires first.
    by_age: BTreeMap<(Instant, u64), [u8; 16]>,
    free: Vec<u32>,
    /// Slots ever used; the next new one.
    used: u32,
    /// Frames sealed so far: the next nonce, never reused under the key.
    sealed: u64,
    slots: Slots,
}

pub struct Store {
    inner: Mutex<Inner>,
    key: Zeroizing<[u8; 32]>,
    max_frames: usize,
    retention: Duration,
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

impl Store {
    /// A store of at most `max_frames` (capped at `MAX_FRAMES`) in memory.
    pub fn new(max_frames: usize, retention: Duration) -> Self {
        Self::with_slots(Slots::Memory(Vec::new()), max_frames, retention)
    }

    /// A store of at most `max_frames` (capped at `MAX_FRAMES`) whose
    /// frames are kept in the file at `path`, created with mode 0600 and
    /// emptied: what an earlier run left there no longer opens.
    pub fn with_file(path: &Path, max_frames: usize, retention: Duration) -> io::Result<Self> {
        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).mode(0o600).open(path)?;
        Ok(Self::with_slots(Slots::File(f), max_frames, retention))
    }

    /// [`Store::with_file`] over a file already open, as it is.
    #[doc(hidden)]
    pub fn with_open_file(f: std::fs::File, max_frames: usize, retention: Duration) -> Self {
        Self::with_slots(Slots::File(f), max_frames, retention)
    }

    fn with_slots(slots: Slots, max_frames: usize, retention: Duration) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsEntropy.fill(&mut *key);
        let inner =
            Inner { held: HashMap::new(), by_age: BTreeMap::new(), free: Vec::new(), used: 0, sealed: 0, slots };
        Store { inner: Mutex::new(inner), key, max_frames: max_frames.min(MAX_FRAMES), retention }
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

    /// Handles one mailbox operation on `id`. A slot that cannot be written
    /// answers 503 and one that cannot be read or opened 500; the frame is
    /// then neither stored nor dropped.
    pub fn handle_op(&self, op: ohttp::Op, id: &[u8; 16], body: &[u8], now: Instant) -> Answer {
        let mut g = self.inner.lock().unwrap();
        let st = &mut *g;
        // Expire frames whose PUT is `retention` or more before `now`.
        while let Some((&(at, n), &old)) = st.by_age.first_key_value() {
            if now.saturating_duration_since(at) < self.retention {
                break;
            }
            st.by_age.remove(&(at, n));
            if let Some(h) = st.held.remove(&old) {
                st.free.push(h.slot);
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
                if st.slots.write(slot, &seal(&self.key, n, &[], body)).is_err() {
                    return answer(503);
                }
                if st.free.pop().is_none() {
                    st.used += 1;
                }
                st.held.insert(*id, Held { slot, n, at: now });
                st.by_age.insert((now, n), *id);
                answer(201)
            }
            ohttp::Op::Get => {
                let Some(h) = st.held.get(id).copied() else { return answer(404) };
                let frame = st.slots.read(h.slot).ok().and_then(|c| open(&self.key, h.n, &[], &c).ok());
                match frame {
                    Some(frame) => Answer { status: 200, body: frame },
                    None => answer(500),
                }
            }
            ohttp::Op::Delete => {
                if let Some(h) = st.held.remove(id) {
                    st.by_age.remove(&(h.at, h.n));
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

/// Serves `store` behind `gateway` on `listener` until the process ends,
/// within `limits` (`http`).
pub fn serve(
    listener: std::net::TcpListener,
    limits: http::Limits,
    store: std::sync::Arc<Store>,
    gateway: std::sync::Arc<ohttp::Gateway>,
) -> std::io::Result<()> {
    http::run(listener, limits, MAX_BODY, move |r: http::Req| {
        let a = handle_http(&store, &gateway, &r.method, &r.path, r.content_type.as_deref(), &r.body, Instant::now(), &mut OsEntropy);
        async move { a }
    })
}
