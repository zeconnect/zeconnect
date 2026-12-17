//! Session (docs/CONNECT.md §5): per-direction hash chains, one key per
//! message, mailbox id per message, X-Wing rekey, revocation.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::access::{
    AccessGrant, AccessRequest, AddressAnswer, AddressQuery, CanPay, CanPayAnswer, CanPayLedger, CanPayQuery,
    HistoryAnswer, HistoryQuery, MAX_OPEN_ACCESS_REQUESTS, Modules, SignInAssembly, SignInOutcome, SignInPart,
    SignInRequest, sign_in, sign_in_parts,
};
use crate::codec::{Reader, Writer, block, unblock};
use crate::crypto::{self, Entropy, FRAME_LEN, KEM_CT_LEN, KEM_PK_LEN, KemSecret, TAG_LEN, hkdf, hkdf_expand, sha256};
use crate::messages::{
    AppHello, MAX_QUERY_TXIDS, PaymentResult, RequestState, RequestStatusAnswer, RequestStatusQuery, SwapPaymentRequest,
    SwapPaymentResult, TxStatusAnswer, TxStatusQuery, WalletHello,
};
use crate::payment::{CheckedPayment, PaymentSpec, build_request, check_request};
use crate::{Error, Outgoing};

pub const MAX_SKIP: u64 = 64;

/// The largest chain counter restored state may carry: a receive window of
/// `MAX_SKIP + 1` ids above it, and a step past that, stay within `u64`.
pub const MAX_CHAIN_N: u64 = u64::MAX - 2 * (MAX_SKIP + 1);
/// Rekey after this many messages sent in one epoch (§5.3).
pub const REKEY_MESSAGES: u32 = 20;
/// ... or after this many seconds.
pub const REKEY_SECS: u64 = 24 * 3600;
/// An offer outstanding this long is sent again, with the same key (§5.3):
/// 14 days = 1 209 600 s, the retention period a directory SHOULD keep at
/// least (§3), after which the first copy may be gone unread.
pub const REKEY_RESEND_SECS: u64 = 14 * 24 * 3600;
/// Request code symbols (§6.2.1): Crockford base32, no I, L, O or U.
pub const REQUEST_CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Request ids a session remembers: a wallet those it received, to refuse
/// duplicates (§6.2); an app those it sent, the only ones it may ask about
/// (§6.4).
pub const SEEN_CAP: usize = 1024;
/// Queries one side holds open at once (§6.4); the oldest is forgotten
/// when another is sent or received.
pub const MAX_QUERIES: usize = 16;
const BODY_BLOCK: usize = FRAME_LEN - TAG_LEN;

pub const T_PAYMENT_REQUEST: u8 = 0x10;
pub const T_PAYMENT_RESULT: u8 = 0x11;
pub const T_REQUEST_STATUS_QUERY: u8 = 0x12;
pub const T_REQUEST_STATUS_ANSWER: u8 = 0x13;
pub const T_TX_STATUS_QUERY: u8 = 0x14;
pub const T_TX_STATUS_ANSWER: u8 = 0x15;
pub const T_SWAP_PAYMENT_REQUEST: u8 = 0x16;
pub const T_SWAP_PAYMENT_RESULT: u8 = 0x17;
pub const T_ACCESS_REQUEST: u8 = 0x40;
pub const T_ACCESS_GRANT: u8 = 0x41;
pub const T_ADDRESS_QUERY: u8 = 0x42;
pub const T_ADDRESS_ANSWER: u8 = 0x43;
pub const T_SIGN_IN_REQUEST: u8 = 0x44;
pub const T_SIGN_IN_PART: u8 = 0x45;
pub const T_HISTORY_QUERY: u8 = 0x46;
pub const T_HISTORY_ANSWER: u8 = 0x47;
pub const T_CAN_PAY_QUERY: u8 = 0x48;
pub const T_CAN_PAY_ANSWER: u8 = 0x49;
pub const T_REVOKE: u8 = 0x20;
pub const T_REKEY_OFFER: u8 = 0x30;
pub const T_REKEY_ACCEPT: u8 = 0x31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    App,
    Wallet,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Chain {
    ck: [u8; 32],
    mb: [u8; 32],
    pub(crate) n: u64,
}

impl Chain {
    fn id(&self, e: u32, n: u64) -> [u8; 16] {
        let mut info = b"id".to_vec();
        info.extend_from_slice(&e.to_be_bytes());
        info.extend_from_slice(&n.to_be_bytes());
        hkdf_expand(&self.mb, &info)
    }
    /// Returns the key for message `self.n`, wiped when dropped, and advances.
    fn step(&mut self) -> Zeroizing<[u8; 32]> {
        let out: Zeroizing<[u8; 64]> = hkdf(&self.ck, b"", b"zeconnect/v1/msg");
        self.ck.copy_from_slice(&out[..32]);
        self.n += 1;
        let mut mk = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&out[32..]);
        mk
    }
}

/// One epoch's chains. The root they came from is not kept here: the
/// session holds only the current root, and the previous epoch keeps its
/// receive chain, and its send chain only for an accepter (§5.3).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Epoch {
    pub(crate) e: u32,
    /// None only in a previous epoch whose send chain was deleted.
    send: Option<Chain>,
    recv: Chain,
    /// (id, message key) for frames skipped over, oldest first.
    skipped: Vec<([u8; 16], [u8; 32])>,
}

impl Epoch {
    fn new(e: u32, root: &[u8; 32], role: Role) -> Self {
        let out: Zeroizing<[u8; 128]> = hkdf(root, b"", b"zeconnect/v1/epoch");
        let c = |i: usize| Chain {
            ck: out[i * 32..i * 32 + 32].try_into().unwrap(),
            mb: out[(i + 2) * 32..(i + 3) * 32].try_into().unwrap(),
            n: 0,
        };
        let (aw, wa) = (c(0), c(1));
        let (send, recv) = match role {
            Role::App => (aw, wa),
            Role::Wallet => (wa, aw),
        };
        Epoch { e, send: Some(send), recv, skipped: Vec::new() }
    }

    /// Epoch 0 with all-zero chains: what a revoked session holds and saves.
    fn wiped() -> Self {
        let zero = || Chain { ck: [0; 32], mb: [0; 32], n: 0 };
        Epoch { e: 0, send: Some(zero()), recv: zero(), skipped: Vec::new() }
    }

    fn poll_ids(&self, window: u64) -> Vec<[u8; 16]> {
        let mut ids: Vec<[u8; 16]> = self.skipped.iter().map(|(id, _)| *id).collect();
        ids.extend((0..window.min(MAX_SKIP + 1)).map(|k| self.recv.id(self.e, self.recv.n + k)));
        ids
    }

    /// Opens `frame` if `id` belongs to this epoch. On success returns the
    /// updated epoch; `self` is untouched either way.
    fn try_open(&self, id: &[u8; 16], frame: &[u8]) -> Option<(Epoch, Vec<u8>)> {
        let mut next = self.clone();
        if let Some(pos) = next.skipped.iter().position(|(i, _)| i == id) {
            let mk = Zeroizing::new(next.skipped.remove(pos).1);
            let pt = open_frame(&mk, id, frame).ok()?;
            return Some((next, pt));
        }
        let k = (0..=MAX_SKIP).find(|&k| self.recv.id(self.e, self.recv.n + k) == *id)?;
        for _ in 0..k {
            let skipped_id = next.recv.id(next.e, next.recv.n);
            let mk = next.recv.step();
            next.skipped.push((skipped_id, *mk));
        }
        let mk = next.recv.step();
        let excess = next.skipped.len().saturating_sub(MAX_SKIP as usize);
        next.skipped.drain(..excess);
        let pt = open_frame(&mk, id, frame).ok()?;
        Some((next, pt))
    }
}

/// Seals `ty || body` as the next message of `ep`'s sending chain.
fn seal_in(ep: &mut Epoch, ty: u8, body: &[u8]) -> Result<Outgoing, Error> {
    let send = ep.send.as_mut().ok_or(Error::State("send chain deleted"))?;
    let mut pt = vec![ty];
    pt.extend_from_slice(body);
    let pt = block(BODY_BLOCK, &pt)?;
    let id = send.id(ep.e, send.n);
    let mk = send.step();
    Ok(Outgoing { id, frame: crypto::seal(&mk, 0, &frame_ad(&id), &pt) })
}

fn frame_ad(id: &[u8; 16]) -> [u8; 17] {
    let mut ad = [0u8; 17];
    ad[0] = 0x01;
    ad[1..].copy_from_slice(id);
    ad
}

fn open_frame(mk: &[u8; 32], id: &[u8; 16], frame: &[u8]) -> Result<Vec<u8>, Error> {
    if frame.len() != FRAME_LEN {
        return Err(Error::Malformed("frame length"));
    }
    let pt = crypto::open(mk, 0, &frame_ad(id), frame)?;
    Ok(unblock(&pt)?.to_vec())
}

/// §6.2.1: the first 20 bits of
/// HKDF(salt = code_key, ikm = request_id, info = "zeconnect/v1/request-code", 3),
/// most significant first, as four 5-bit indexes into the alphabet.
pub fn request_code(code_key: &[u8; 32], request_id: &[u8; 16]) -> String {
    let out: Zeroizing<[u8; 3]> = hkdf(code_key, request_id, b"zeconnect/v1/request-code");
    let v = (u32::from(out[0]) << 16 | u32::from(out[1]) << 8 | u32::from(out[2])) >> 4;
    (0..4).map(|i| REQUEST_CODE_ALPHABET[((v >> (15 - 5 * i)) & 31) as usize] as char).collect()
}

/// A decrypted message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// `prev` is true when the frame belonged to the previous epoch.
    Body { ty: u8, body: Vec<u8>, prev: bool },
    Revoked,
}

/// What a received frame meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Wallet side: a request that passed every §6.2 rule.
    PaymentRequest { request_id: [u8; 16], uri: String, payments: Vec<CheckedPayment> },
    /// App side: the outcome of a request this session sent.
    PaymentResult(PaymentResult),
    /// Wallet side: a swap payment request that passed every SWAP §2 rule.
    SwapPaymentRequest(SwapPaymentRequest),
    /// App side: the outcome of a swap payment request this session sent.
    SwapPaymentResult(SwapPaymentResult),
    /// Wallet side: the app asks what became of `request_id` (§6.4).
    RequestStatusQuery(RequestStatusQuery),
    /// Wallet side: the app asks about transactions (§6.5).
    TxStatusQuery(TxStatusQuery),
    /// App side: the answer to a RequestStatusQuery this session sent.
    RequestStatus(RequestStatusAnswer),
    /// App side: the answer to a TxStatusQuery this session sent.
    TxStatus(TxStatusAnswer),
    /// Wallet side: the app asks for modules (ACCESS §2). The wallet shows
    /// each one it supports and answers with [`Session::grant_access`].
    AccessRequest(AccessRequest),
    /// App side: the modules now granted (ACCESS §2, §2.3).
    AccessGrant(AccessGrant),
    /// Wallet side: the app asks for its address (ACCESS §4).
    AddressQuery(AddressQuery),
    /// App side: the session's address.
    Address(AddressAnswer),
    /// Wallet side: the app asks for a sign-in (ACCESS §5).
    SignInRequest(SignInRequest),
    /// App side: a part of a sign-in answer arrived; more are to come.
    SignInPending { query_id: [u8; 16] },
    /// App side: a sign-in answer, its signature checked when signed.
    SignIn { query_id: [u8; 16], outcome: SignInOutcome },
    /// Wallet side: the app asks for a page of history (ACCESS §6, §7);
    /// `full` when `fullHistory` is granted.
    HistoryQuery { query: HistoryQuery, full: bool },
    /// App side: a page of history.
    History(HistoryAnswer),
    /// Wallet side: the app asks whether the account can pay (ACCESS §8).
    CanPayQuery(CanPayQuery),
    /// App side: the answer to a CanPayQuery.
    CanPay(CanPayAnswer),
    Revoked,
    /// At `epoch` after a rekey; `reply`, a RekeyAccept, must be sent. It
    /// is a copy of the accept already sent when the offerer sent its
    /// offer again (§5.3); the epoch is then unchanged.
    Rekeyed { epoch: u32, reply: Option<Outgoing> },
    /// A rekey offer dropped by the tie rule.
    Ignored,
}

/// What an open query asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    Request([u8; 16]),
    Tx(Vec<[u8; 32]>),
    /// ACCESS §4.
    Address,
    /// ACCESS §5: the request, and on the app side the parts received.
    SignIn(Box<SignInRequest>, Box<SignInAssembly>),
    /// ACCESS §6, §7: the page's cursor.
    History(u64),
    /// ACCESS §8: the amount asked about.
    CanPay(u64),
}

impl Query {
    /// The module whose grant this query needs; none for CONNECT's own.
    fn module(&self) -> Modules {
        match self {
            Query::Request(_) | Query::Tx(_) => Modules::NONE,
            Query::Address => Modules::ADDRESS,
            Query::SignIn(..) => Modules::SIGN_IN,
            Query::History(_) => Modules::HISTORY,
            Query::CanPay(_) => Modules::CAN_PAY,
        }
    }
}

/// Access module state (ACCESS §2), saved with the session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct AccessState {
    /// App: `supported` of the latest grant. Wallet: of the latest it sent.
    supported: Modules,
    granted: Modules,
    /// `fullHistory`'s start when granted, else 0.
    since: u64,
    /// Open AccessRequests and the modules each asked for, oldest first.
    open: Vec<([u8; 16], Modules)>,
    /// Wallet: the canPay rate limit (ACCESS §8).
    can_pay: CanPayLedger,
}

impl AccessState {
    fn open_request(&mut self, request_id: [u8; 16], modules: Modules) {
        if self.open.len() >= MAX_OPEN_ACCESS_REQUESTS {
            self.open.remove(0);
        }
        self.open.push((request_id, modules));
    }

    /// The set a grant may hold (ACCESS §2.2, §2.3): within what is held
    /// already, plus what the open request named asked for. Returns the
    /// request's position, None for a withdrawal.
    fn check_grant(&self, g: &AccessGrant) -> Result<Option<usize>, Error> {
        g.check()?;
        let (pos, asked) = if g.is_withdrawal() {
            (None, Modules::NONE)
        } else {
            let pos = self.open.iter().position(|(id, _)| *id == g.request_id).ok_or(Error::UnknownRequest)?;
            (Some(pos), self.open[pos].1)
        };
        if !self.granted.union(asked).contains(g.granted) {
            return Err(Error::Access("granted a module that was neither held nor asked for"));
        }
        if self.granted.contains(Modules::FULL_HISTORY) && g.granted.contains(Modules::FULL_HISTORY) && g.since != self.since
        {
            return Err(Error::Access("fullHistory's since changed while held"));
        }
        Ok(pos)
    }

    fn apply_grant(&mut self, g: &AccessGrant, pos: Option<usize>) {
        if let Some(p) = pos {
            self.open.remove(p);
        }
        self.supported = g.supported;
        self.granted = g.granted;
        self.since = g.since;
    }

    fn write(&self, w: &mut Writer) {
        w.u32(self.supported.bits()).u32(self.granted.bits()).u64(self.since);
        w.u8(self.open.len() as u8);
        for (id, m) in &self.open {
            w.bytes(id).u32(m.bits());
        }
        self.can_pay.write(w);
    }

    fn read(r: &mut Reader) -> Result<Self, Error> {
        let supported = Modules::from_bits(r.u32()?);
        let granted = Modules::from_bits(r.u32()?);
        let since = r.u64()?;
        AccessGrant { request_id: [0; 16], supported, granted, since }
            .check()
            .map_err(|_| Error::Malformed("access grant state"))?;
        let n = r.u8()? as usize;
        if n > MAX_OPEN_ACCESS_REQUESTS {
            return Err(Error::Malformed("open access requests"));
        }
        let open = (0..n).map(|_| Ok((r.array()?, Modules::from_bits(r.u32()?)))).collect::<Result<Vec<_>, Error>>()?;
        if open.iter().enumerate().any(|(i, (id, _))| open[..i].iter().any(|(p, _)| p == id)) {
            return Err(Error::Malformed("open access requests"));
        }
        Ok(AccessState { supported, granted, since, open, can_pay: CanPayLedger::read(r)? })
    }
}

/// Accepter: the RekeyAccept that moved this side to the current epoch,
/// kept while the previous epoch is (§5.3): SHA-256 of the offer's `pkR`
/// and the `ctR` sent for it.
#[derive(Clone)]
struct SentAccept {
    offer: [u8; 32],
    ct: [u8; KEM_CT_LEN],
}

pub struct Session {
    role: Role,
    /// Root of the current epoch; the previous epoch's root is overwritten
    /// at the switch (§5.3).
    root: Zeroizing<[u8; 32]>,
    cur: Epoch,
    prev: Option<Epoch>,
    wallet_hello: WalletHello,
    app_hello: AppHello,
    revoked: bool,
    /// App: requests sent without a result. Wallet: requests received without a result.
    pub(crate) pending: Vec<[u8; 16]>,
    /// The ids in `pending` that are swap payment requests (SWAP §2), whose
    /// result is a SwapPaymentResult rather than a PaymentResult.
    swap_pending: Vec<[u8; 16]>,
    /// Wallet: request ids received. App: request ids sent. Newest last, at
    /// most SEEN_CAP.
    seen: Vec<[u8; 16]>,
    rekey_sk: Option<KemSecret>,
    /// When the outstanding RekeyOffer was last sent. None with no offer,
    /// and for an offer restored from a state that did not record it.
    rekey_offered: Option<u64>,
    /// Request code key from the handshake split (§4.4). None for a session
    /// restored from a state before version 4.
    code_key: Option<Zeroizing<[u8; 32]>>,
    sent_in_epoch: u32,
    epoch_started: Option<u64>,
    /// App: queries sent without an answer. Wallet: queries received without
    /// an answer. Oldest first, at most MAX_QUERIES.
    queries: Vec<([u8; 16], Query)>,
    /// Set when this side accepted the offer that began the current epoch
    /// and has not yet opened a frame of it; None otherwise.
    sent_accept: Option<SentAccept>,
    access: AccessState,
}

impl Session {
    pub(crate) fn new(
        role: Role,
        root: Zeroizing<[u8; 32]>,
        code_key: Zeroizing<[u8; 32]>,
        wallet_hello: WalletHello,
        app_hello: AppHello,
    ) -> Self {
        Session {
            role,
            cur: Epoch::new(0, &root, role),
            root,
            prev: None,
            wallet_hello,
            app_hello,
            revoked: false,
            pending: Vec::new(),
            swap_pending: Vec::new(),
            seen: Vec::new(),
            rekey_sk: None,
            rekey_offered: None,
            code_key: Some(code_key),
            sent_in_epoch: 0,
            epoch_started: None,
            queries: Vec::new(),
            sent_accept: None,
            access: AccessState::default(),
        }
    }

    /// The request code of `request_id` (§6.2.1): four symbols of
    /// [`REQUEST_CODE_ALPHABET`], the same on both sides of this session.
    /// The app shows it for a request it sent, the wallet for one it
    /// received.
    pub fn request_code(&self, request_id: &[u8; 16]) -> Result<String, Error> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        let key = self.code_key.as_ref().ok_or(Error::State("session restored without a request code key"))?;
        Ok(request_code(key, request_id))
    }

    pub fn role(&self) -> Role {
        self.role
    }
    pub fn epoch(&self) -> u32 {
        self.cur.e
    }
    pub fn wallet_hello(&self) -> &WalletHello {
        &self.wallet_hello
    }
    pub fn app_hello(&self) -> &AppHello {
        &self.app_hello
    }
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Mailbox ids to poll: skipped ids, then the next `window` ids of the
    /// current epoch (and of the previous epoch while it is kept).
    pub fn poll_ids(&self, window: u64) -> Vec<[u8; 16]> {
        if self.revoked {
            return Vec::new();
        }
        let mut ids = self.cur.poll_ids(window);
        if let Some(p) = &self.prev {
            ids.extend(p.poll_ids(window));
        }
        ids
    }

    pub(crate) fn seal(&mut self, ty: u8, body: &[u8]) -> Result<Outgoing, Error> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        let out = seal_in(&mut self.cur, ty, body)?;
        self.sent_in_epoch = self.sent_in_epoch.saturating_add(1);
        Ok(out)
    }

    /// Decrypts a frame fetched from `id`. A frame that fails leaves the
    /// session unchanged.
    pub(crate) fn open_raw(&mut self, id: &[u8; 16], frame: &[u8]) -> Result<Incoming, Error> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        let (pt, in_prev) = if let Some((next, pt)) = self.cur.try_open(id, frame) {
            self.cur = next;
            (pt, false)
        } else if let Some((next, pt)) = self.prev.as_ref().and_then(|p| p.try_open(id, frame)) {
            self.prev = Some(next);
            (pt, true)
        } else {
            return Err(Error::Crypto);
        };
        if !in_prev {
            // first valid frame of the current epoch: the peer has moved,
            // so it holds the accept that moved this side. The previous
            // epoch's receive chain stays until the next switch: frames the
            // peer sealed in it before moving may still be unread.
            if let Some(p) = &mut self.prev {
                p.send = None; // Chain zeroizes on drop
            }
            self.sent_accept = None;
        }
        let (&ty, body) = pt.split_first().ok_or(Error::Malformed("empty body"))?;
        if ty == T_REVOKE {
            if !body.is_empty() {
                return Err(Error::Malformed("revoke body"));
            }
            self.wipe();
            return Ok(Incoming::Revoked);
        }
        Ok(Incoming::Body { ty, body: body.to_vec(), prev: in_prev })
    }

    /// Seals `ty || body` as this side's next message without the checks
    /// of the typed senders, for a peer's parsers to read.
    #[cfg(feature = "fuzzing")]
    pub fn fuzz_seal(&mut self, ty: u8, body: &[u8]) -> Result<Outgoing, Error> {
        self.seal(ty, body)
    }

    /// Empties the sent/received id record, as a version 1 or 2 app state
    /// holds it.
    #[cfg(test)]
    pub(crate) fn clear_seen_for_test(&mut self) {
        self.seen.clear();
    }

    #[cfg(test)]
    pub(crate) fn root_for_test(&self) -> [u8; 32] {
        *self.root
    }

    /// The current epoch's root, for the session differential lane
    /// (examples/gen_session.rs).
    #[cfg(feature = "fuzzing")]
    pub fn root_for_diff(&self) -> [u8; 32] {
        *self.root
    }

    #[cfg(test)]
    pub(crate) fn wallet_hello_mut_for_test(&mut self) -> &mut WalletHello {
        &mut self.wallet_hello
    }

    pub fn pending_requests(&self) -> &[[u8; 16]] {
        &self.pending
    }

    /// Open queries, oldest first: sent (app) or received (wallet).
    pub fn pending_queries(&self) -> &[([u8; 16], Query)] {
        &self.queries
    }

    fn open_query(&mut self, query_id: [u8; 16], q: Query) {
        if self.queries.len() >= MAX_QUERIES {
            self.queries.remove(0);
        }
        self.queries.push((query_id, q));
    }

    /// A CONNECT query needs `queries` (§6.4); a module query needs `access`
    /// and its module granted (ACCESS §2.2). Either side, before sending or
    /// on receipt.
    fn check_query_allowed(&self, q: &Query) -> Result<(), Error> {
        let m = q.module();
        if m.is_empty() {
            return if self.wallet_hello.queries() { Ok(()) } else { Err(Error::QueriesUnsupported) };
        }
        if !self.wallet_hello.access() {
            return Err(Error::AccessUnsupported);
        }
        if !self.access.granted.intersects(m) {
            return Err(Error::Access("module not granted"));
        }
        Ok(())
    }

    /// True for a view-only session (ACCESS §3): no payment request of any kind.
    pub fn is_view_only(&self) -> bool {
        self.app_hello.max_zat == 0
    }

    fn check_not_view_only(&self) -> Result<(), Error> {
        if self.is_view_only() { Err(Error::Access("view-only session")) } else { Ok(()) }
    }

    /// The modules granted to this session (ACCESS §2).
    pub fn granted_modules(&self) -> Modules {
        self.access.granted
    }

    /// App: every module the wallet implements, from its latest grant.
    /// Wallet: the `supported` it last sent.
    pub fn supported_modules(&self) -> Modules {
        self.access.supported
    }

    /// `fullHistory`'s start while it is granted, else 0 (ACCESS §7).
    pub fn full_history_since(&self) -> u64 {
        self.access.since
    }

    /// App: asks for `modules` (ACCESS §2). An empty set asks for nothing
    /// and learns `supported` without a screen.
    pub fn request_access(&mut self, modules: Modules, rng: &mut dyn Entropy) -> Result<([u8; 16], Outgoing), Error> {
        if self.role != Role::App {
            return Err(Error::WrongDirection);
        }
        if !self.wallet_hello.access() {
            return Err(Error::AccessUnsupported);
        }
        let mut request_id = [0u8; 16];
        while request_id == [0; 16] {
            rng.fill(&mut request_id); // all zeros names a withdrawal
        }
        let out = self.seal(T_ACCESS_REQUEST, &AccessRequest { request_id, modules }.encode())?;
        self.access.open_request(request_id, modules);
        Ok((request_id, out))
    }

    /// Wallet: answers the open AccessRequest `request_id`, or with None
    /// reports a withdrawal (ACCESS §2.2, §2.3). `granted` is the whole set
    /// the session now holds: within what it held plus what the request
    /// asked for, within `supported`, and only modules this core carries.
    /// Open queries of modules no longer granted are dropped.
    pub fn grant_access(
        &mut self,
        request_id: Option<[u8; 16]>,
        supported: Modules,
        granted: Modules,
        since: u64,
    ) -> Result<Outgoing, Error> {
        if self.role != Role::Wallet {
            return Err(Error::WrongDirection);
        }
        if !self.wallet_hello.access() {
            return Err(Error::AccessUnsupported);
        }
        if !Modules::KNOWN.contains(supported) {
            return Err(Error::Access("supported names a module this core does not carry"));
        }
        let g = AccessGrant { request_id: request_id.unwrap_or([0; 16]), supported, granted, since };
        if request_id == Some([0; 16]) {
            return Err(Error::Access("request id"));
        }
        let pos = self.access.check_grant(&g)?;
        let out = self.seal(T_ACCESS_GRANT, &g.encode()?)?;
        self.access.apply_grant(&g, pos);
        self.drop_ungranted_queries();
        Ok(out)
    }

    fn drop_ungranted_queries(&mut self) {
        let granted = self.access.granted;
        self.queries.retain(|(_, q)| {
            let m = q.module();
            m.is_empty() || granted.intersects(m)
        });
    }

    /// App: asks for the session's own address (ACCESS §4).
    pub fn query_address(&mut self, rng: &mut dyn Entropy) -> Result<([u8; 16], Outgoing), Error> {
        self.app_query(T_ADDRESS_QUERY, |query_id| Ok(AddressQuery { query_id }.encode()), Query::Address, rng)
    }

    /// App: asks for a sign-in to `origin` (ACCESS §5). `nonce` comes from
    /// the verifier; `algs` are accepted algorithm ids, preferred first.
    pub fn request_sign_in(
        &mut self,
        origin: &str,
        nonce: [u8; 32],
        issued_at: u64,
        expires: u64,
        algs: &[u16],
        rng: &mut dyn Entropy,
    ) -> Result<([u8; 16], Outgoing), Error> {
        let req = SignInRequest { query_id: [0; 16], origin: origin.to_owned(), nonce, issued_at, expires, algs: algs.to_vec() };
        req.check()?;
        let q = Query::SignIn(Box::new(req.clone()), Box::default());
        let (query_id, out) = self.app_query(T_SIGN_IN_REQUEST, |query_id| SignInRequest { query_id, ..req }.encode(), q, rng)?;
        if let Some((_, Query::SignIn(r, _))) = self.queries.last_mut() {
            r.query_id = query_id;
        }
        Ok((query_id, out))
    }

    /// App: asks for a page of history (ACCESS §6, §7); `cursor` 0 for the newest.
    pub fn query_history(&mut self, cursor: u64, rng: &mut dyn Entropy) -> Result<([u8; 16], Outgoing), Error> {
        self.app_query(T_HISTORY_QUERY, |query_id| Ok(HistoryQuery { query_id, cursor }.encode()), Query::History(cursor), rng)
    }

    /// App: asks whether the account can pay `zat` (ACCESS §8).
    pub fn query_can_pay(&mut self, zat: u64, rng: &mut dyn Entropy) -> Result<([u8; 16], Outgoing), Error> {
        let max = self.app_hello.max_zat;
        self.app_query(T_CAN_PAY_QUERY, |query_id| CanPayQuery { query_id, zat }.encode(max), Query::CanPay(zat), rng)
    }

    /// Wallet: the open module query `query_id`, if it is of `kind`'s module.
    fn wallet_module_query(&self, query_id: &[u8; 16], kind: Modules) -> Result<(usize, &Query), Error> {
        let (pos, q) = self.wallet_query(query_id)?;
        if q.module() != kind {
            return Err(Error::Malformed("answer does not match its query"));
        }
        Ok((pos, q))
    }

    /// Wallet: answers an AddressQuery with the session's own address (ACCESS §4).
    pub fn answer_address(&mut self, query_id: [u8; 16], address: &str) -> Result<Outgoing, Error> {
        let (pos, _) = self.wallet_module_query(&query_id, Modules::ADDRESS)?;
        let body = AddressAnswer { query_id, address: address.to_owned() }.encode(self.wallet_hello.network)?;
        let out = self.seal(T_ADDRESS_ANSWER, &body)?;
        self.queries.remove(pos);
        Ok(out)
    }

    /// Wallet: answers a SignInRequest (ACCESS §5). With `approved`, signs
    /// with the key of its origin for `account`, derived from `seed`
    /// (ACCESS §5.2); otherwise answers declined. `rnd` is fresh randomness
    /// for hedged signing. Returns the frames to send, in order.
    pub fn answer_sign_in(
        &mut self,
        query_id: [u8; 16],
        approved: bool,
        seed: &[u8],
        account: u32,
        now: u64,
        rnd: [u8; 32],
    ) -> Result<Vec<Outgoing>, Error> {
        let (pos, q) = self.wallet_module_query(&query_id, Modules::SIGN_IN)?;
        let Query::SignIn(req, _) = q else { unreachable!("module checked") };
        let outcome = if approved { sign_in(seed, account, req, now, rnd)? } else { SignInOutcome::Declined };
        let mut out = Vec::new();
        for part in sign_in_parts(query_id, &outcome) {
            out.push(self.seal(T_SIGN_IN_PART, &part.encode()?)?);
        }
        self.queries.remove(pos);
        Ok(out)
    }

    /// Wallet: answers a HistoryQuery (ACCESS §6, §7). Under `fullHistory`
    /// the answer's `since` is the grant's.
    pub fn answer_history(&mut self, answer: &HistoryAnswer) -> Result<Outgoing, Error> {
        let (pos, _) = self.wallet_module_query(&answer.query_id, Modules::HISTORY)?;
        if self.access.granted.contains(Modules::FULL_HISTORY) && answer.since != self.access.since {
            return Err(Error::Access("fullHistory answers from the grant's since"));
        }
        let out = self.seal(T_HISTORY_ANSWER, &answer.encode()?)?;
        self.queries.remove(pos);
        Ok(out)
    }

    /// Wallet: answers a CanPayQuery (ACCESS §8). Yes or no counts against
    /// the rate limit and is refused past it, where the answer is Limited.
    pub fn answer_can_pay(&mut self, answer: &CanPayAnswer, now: u64) -> Result<Outgoing, Error> {
        let (pos, q) = self.wallet_module_query(&answer.query_id, Modules::CAN_PAY)?;
        let Query::CanPay(zat) = *q else { unreachable!("module checked") };
        let mut ledger = self.access.can_pay.clone();
        if matches!(answer.answer, CanPay::Yes | CanPay::No) && !ledger.admit(zat, now) {
            return Err(Error::Access("canPay limit reached: answer Limited"));
        }
        let out = self.seal(T_CAN_PAY_ANSWER, &answer.encode())?;
        self.access.can_pay = ledger;
        self.queries.remove(pos);
        Ok(out)
    }

    fn app_query(&mut self, ty: u8, body: impl FnOnce([u8; 16]) -> Result<Vec<u8>, Error>, q: Query, rng: &mut dyn Entropy)
        -> Result<([u8; 16], Outgoing), Error> {
        if self.role != Role::App {
            return Err(Error::WrongDirection);
        }
        self.check_query_allowed(&q)?;
        if let Query::Request(rid) = &q
            && !self.sent_here(rid)
        {
            return Err(Error::UnknownRequest);
        }
        let mut query_id = [0u8; 16];
        rng.fill(&mut query_id);
        let out = self.seal(ty, &body(query_id)?)?;
        self.open_query(query_id, q);
        Ok((query_id, out))
    }

    /// App: true for a request this session sent: one still without a
    /// result, or one of the last SEEN_CAP sent.
    fn sent_here(&self, request_id: &[u8; 16]) -> bool {
        self.pending.contains(request_id) || self.seen.contains(request_id)
    }

    /// App: true for a request this session sent and has no result for, or
    /// one of the last SEEN_CAP it sent; false for an id it never sent, such
    /// as one sealed by a state that was not saved before the app stopped
    /// (§3). Refused with `WrongDirection` on a wallet.
    pub fn sent_request(&self, request_id: &[u8; 16]) -> Result<bool, Error> {
        if self.role != Role::App {
            return Err(Error::WrongDirection);
        }
        Ok(self.sent_here(request_id))
    }

    /// App: asks what became of `request_id` (§6.4). Refused with
    /// `UnknownRequest` for a request this session did not send, or sent
    /// more than SEEN_CAP requests ago and since answered.
    pub fn query_request_status(&mut self, request_id: [u8; 16], rng: &mut dyn Entropy)
        -> Result<([u8; 16], Outgoing), Error> {
        let body = |query_id| Ok(RequestStatusQuery { query_id, request_id }.encode());
        self.app_query(T_REQUEST_STATUS_QUERY, body, Query::Request(request_id), rng)
    }

    /// App: asks where each of `txids` (explorer byte order) stands (§6.5).
    pub fn query_tx_status(&mut self, txids: &[[u8; 32]], rng: &mut dyn Entropy) -> Result<([u8; 16], Outgoing), Error> {
        let body = |query_id| TxStatusQuery { query_id, txids: txids.to_vec() }.encode();
        self.app_query(T_TX_STATUS_QUERY, body, Query::Tx(txids.to_vec()), rng)
    }

    /// Wallet: the open query `query_id`, removed by the caller on success.
    fn wallet_query(&self, query_id: &[u8; 16]) -> Result<(usize, &Query), Error> {
        if self.role != Role::Wallet {
            return Err(Error::WrongDirection);
        }
        self.queries
            .iter()
            .enumerate()
            .find(|(_, (id, _))| id == query_id)
            .map(|(i, (_, q))| (i, q))
            .ok_or(Error::UnknownQuery)
    }

    /// Wallet: answers a RequestStatusQuery once (§6.4). `Unknown` is
    /// refused for a request id this session received, and otherwise
    /// records the id so the request is refused if it arrives later.
    pub fn answer_request_status(&mut self, answer: &RequestStatusAnswer) -> Result<Outgoing, Error> {
        let (pos, q) = self.wallet_query(&answer.query_id)?;
        if *q != Query::Request(answer.request_id) {
            return Err(Error::Malformed("answer does not match its query"));
        }
        let rid = answer.request_id;
        if answer.state == RequestState::Unknown && (self.seen.contains(&rid) || self.pending.contains(&rid)) {
            return Err(Error::State("unknown for a request this session received"));
        }
        let out = self.seal(T_REQUEST_STATUS_ANSWER, &answer.encode()?)?;
        self.queries.remove(pos);
        if answer.state == RequestState::Unknown {
            self.remember_request(rid);
        }
        Ok(out)
    }

    /// Wallet: answers a TxStatusQuery once, one entry per queried txid in
    /// the query's order (§6.5).
    pub fn answer_tx_status(&mut self, answer: &TxStatusAnswer) -> Result<Outgoing, Error> {
        let (pos, q) = self.wallet_query(&answer.query_id)?;
        let txids: Vec<[u8; 32]> = answer.entries.iter().map(|e| e.txid).collect();
        if *q != Query::Tx(txids) {
            return Err(Error::Malformed("answer does not match its query"));
        }
        let out = self.seal(T_TX_STATUS_ANSWER, &answer.encode()?)?;
        self.queries.remove(pos);
        Ok(out)
    }

    fn remember_request(&mut self, request_id: [u8; 16]) {
        self.seen.push(request_id);
        if self.seen.len() > SEEN_CAP {
            self.seen.remove(0);
        }
    }

    /// App: takes the open query an answer names, if it asked `want`.
    fn close_query(&mut self, query_id: &[u8; 16], want: &Query) -> Result<(), Error> {
        let pos = self.queries.iter().position(|(id, _)| id == query_id).ok_or(Error::UnknownQuery)?;
        if self.queries[pos].1 != *want {
            return Err(Error::Malformed("answer does not match its query"));
        }
        self.queries.remove(pos);
        Ok(())
    }

    /// App: builds, checks and seals a payment request (§6.2).
    pub fn request_payment(
        &mut self,
        specs: &[PaymentSpec],
        rng: &mut dyn Entropy,
    ) -> Result<([u8; 16], Outgoing), Error> {
        if self.role != Role::App {
            return Err(Error::WrongDirection);
        }
        self.check_not_view_only()?;
        if self.pending.len() >= SEEN_CAP {
            return Err(Error::State("too many pending requests"));
        }
        let w = &self.wallet_hello;
        let uri =
            build_request(specs, w.network, self.app_hello.max_zat, w.multi_recipient(), w.nu63(), w.max_payments())?;
        let mut request_id = [0u8; 16];
        rng.fill(&mut request_id);
        let mut body = Writer::default();
        body.bytes(&request_id).str16(&uri, 1, crate::payment::MAX_URI_LEN)?;
        let out = self.seal(T_PAYMENT_REQUEST, &body.0)?;
        self.pending.push(request_id);
        self.remember_request(request_id);
        Ok((request_id, out))
    }

    /// App: checks and seals a swap payment request (SWAP §2) to a wallet
    /// that declared `swaps`. `request_id` in `req` is replaced by a fresh
    /// random one, which is returned.
    pub fn request_swap_payment(&mut self, req: &SwapPaymentRequest, rng: &mut dyn Entropy)
        -> Result<([u8; 16], Outgoing), Error> {
        if self.role != Role::App {
            return Err(Error::WrongDirection);
        }
        if !self.wallet_hello.swaps() {
            return Err(Error::SwapsUnsupported);
        }
        self.check_not_view_only()?;
        if self.pending.len() >= SEEN_CAP {
            return Err(Error::State("too many pending requests"));
        }
        let mut request_id = [0u8; 16];
        rng.fill(&mut request_id);
        let body = SwapPaymentRequest { request_id, ..req.clone() }.encode(self.app_hello.max_zat)?;
        let out = self.seal(T_SWAP_PAYMENT_REQUEST, &body)?;
        self.pending.push(request_id);
        self.swap_pending.push(request_id);
        self.remember_request(request_id);
        Ok((request_id, out))
    }

    /// Takes `request_id` off the pending list, when it is pending and is
    /// a swap request exactly when `swap` is.
    fn take_pending(&mut self, request_id: &[u8; 16], swap: bool) -> Result<(), Error> {
        let pos = self.pending.iter().position(|r| r == request_id).ok_or(Error::UnknownRequest)?;
        let spos = self.swap_pending.iter().position(|r| r == request_id);
        if spos.is_some() != swap {
            return Err(Error::Malformed("result type does not match its request"));
        }
        self.pending.remove(pos);
        if let Some(i) = spos {
            self.swap_pending.remove(i);
        }
        Ok(())
    }

    /// Checks, without changing anything, that `request_id` is pending and
    /// is a swap request exactly when `swap` is.
    fn check_pending(&self, request_id: &[u8; 16], swap: bool) -> Result<(), Error> {
        if !self.pending.contains(request_id) {
            return Err(Error::UnknownRequest);
        }
        if self.swap_pending.contains(request_id) != swap {
            return Err(Error::Malformed("result type does not match its request"));
        }
        Ok(())
    }

    /// Wallet: answers a request received in this session, once.
    pub fn send_result(&mut self, result: &PaymentResult) -> Result<Outgoing, Error> {
        if self.role != Role::Wallet {
            return Err(Error::WrongDirection);
        }
        self.check_pending(&result.request_id, false)?;
        let out = self.seal(T_PAYMENT_RESULT, &result.encode()?)?;
        self.take_pending(&result.request_id, false)?;
        Ok(out)
    }

    /// Wallet: answers a swap payment request received in this session, once.
    pub fn send_swap_result(&mut self, result: &SwapPaymentResult) -> Result<Outgoing, Error> {
        if self.role != Role::Wallet {
            return Err(Error::WrongDirection);
        }
        self.check_pending(&result.request_id, true)?;
        let out = self.seal(T_SWAP_PAYMENT_RESULT, &result.encode()?)?;
        self.take_pending(&result.request_id, true)?;
        Ok(out)
    }

    /// True when this side should call [`Session::start_rekey`] (§5.3): no
    /// offer outstanding and the epoch is due, or an offer outstanding for
    /// [`REKEY_RESEND_SECS`].
    pub fn rekey_due(&mut self, now: u64) -> bool {
        let started = *self.epoch_started.get_or_insert(now);
        if self.revoked {
            return false;
        }
        if self.rekey_sk.is_some() {
            let offered = *self.rekey_offered.get_or_insert(now);
            return now.saturating_sub(offered) >= REKEY_RESEND_SECS;
        }
        self.sent_in_epoch >= REKEY_MESSAGES || now.saturating_sub(started) >= REKEY_SECS
    }

    /// Sends a RekeyOffer (§5.3). With no offer outstanding, generates a
    /// fresh X-Wing key. With one outstanding for [`REKEY_RESEND_SECS`],
    /// sends the same public key again in a new frame, so an accept of
    /// either copy derives the same root; refused before then.
    pub fn start_rekey(&mut self, now: u64, rng: &mut dyn Entropy) -> Result<Outgoing, Error> {
        if let Some(sk) = &self.rekey_sk {
            let offered = *self.rekey_offered.get_or_insert(now);
            if now.saturating_sub(offered) < REKEY_RESEND_SECS {
                return Err(Error::State("rekey already offered"));
            }
            let pk = crypto::kem_public(sk.seed());
            let out = self.seal(T_REKEY_OFFER, &pk)?;
            self.rekey_offered = Some(now);
            return Ok(out);
        }
        let (sk, pk) = crypto::kem_keygen(rng);
        let out = self.seal(T_REKEY_OFFER, &pk)?;
        self.rekey_sk = Some(sk);
        self.rekey_offered = Some(now);
        Ok(out)
    }

    /// Moves to epoch e+1 (§5.3). The old root is overwritten; the old
    /// epoch keeps its receive chain, and its send chain only when
    /// `accepted` (this side sent the RekeyAccept and may send copies).
    fn advance_epoch(&mut self, ss: &[u8; 32], accepted: Option<SentAccept>) {
        let root: Zeroizing<[u8; 32]> = hkdf(&self.root[..], ss, b"zeconnect/v1/rekey");
        let next = Epoch::new(self.cur.e + 1, &root, self.role);
        self.root.copy_from_slice(&root[..]);
        let mut old = std::mem::replace(&mut self.cur, next);
        if accepted.is_none() {
            old.send = None; // Chain zeroizes on drop
        }
        self.prev = Some(old);
        self.rekey_sk = None;
        self.rekey_offered = None;
        self.sent_in_epoch = 0;
        self.epoch_started = None;
        self.sent_accept = accepted;
    }

    /// Accepter, still holding the previous epoch: for a RekeyOffer opened
    /// under it that carries the key this side accepted, the same `ctR`
    /// sealed again as the next message of the previous epoch (§5.3).
    /// None for any other offer.
    fn accept_again(&mut self, pk: &[u8]) -> Result<Option<Outgoing>, Error> {
        let Some(sent) = &self.sent_accept else { return Ok(None) };
        if pk.len() != KEM_PK_LEN || sha256(&[pk]) != sent.offer {
            return Ok(None);
        }
        let ct = sent.ct;
        let prev = self.prev.as_mut().ok_or(Error::State("accept kept without the previous epoch"))?;
        Ok(Some(seal_in(prev, T_REKEY_ACCEPT, &ct)?))
    }

    /// Decrypts and interprets a frame fetched from mailbox `id`.
    pub fn receive(&mut self, id: &[u8; 16], frame: &[u8], rng: &mut dyn Entropy) -> Result<Event, Error> {
        let (ty, body) = match self.open_raw(id, frame)? {
            Incoming::Revoked => return Ok(Event::Revoked),
            Incoming::Body { ty, body, prev } => {
                if prev && ty == T_REKEY_OFFER {
                    // the offer this side accepted, sent again: its accept
                    // did not arrive; any other offer is from a replaced root
                    return Ok(match self.accept_again(&body)? {
                        Some(reply) => Event::Rekeyed { epoch: self.cur.e, reply: Some(reply) },
                        None => Event::Ignored,
                    });
                }
                if prev && ty == T_REKEY_ACCEPT {
                    return Ok(Event::Ignored); // derived from a root already replaced
                }
                (ty, body)
            }
        };
        match (ty, self.role) {
            (T_PAYMENT_REQUEST, Role::Wallet) => {
                self.check_not_view_only()?;
                let mut r = Reader::new(&body);
                let request_id: [u8; 16] = r.array()?;
                let uri = r.str16(1, crate::payment::MAX_URI_LEN)?;
                r.finish()?;
                if self.seen.contains(&request_id) || self.pending.contains(&request_id) {
                    return Err(Error::Malformed("duplicate request id"));
                }
                if self.pending.len() >= SEEN_CAP {
                    return Err(Error::Malformed("too many pending requests"));
                }
                let w = &self.wallet_hello;
                let payments = check_request(
                    &uri,
                    w.network,
                    self.app_hello.max_zat,
                    w.multi_recipient(),
                    w.nu63(),
                    w.max_payments(),
                )?;
                self.remember_request(request_id);
                self.pending.push(request_id);
                Ok(Event::PaymentRequest { request_id, uri, payments })
            }
            (T_PAYMENT_RESULT, Role::App) => {
                let res = PaymentResult::decode(&body)?;
                self.take_pending(&res.request_id, false)?;
                Ok(Event::PaymentResult(res))
            }
            (T_SWAP_PAYMENT_REQUEST, Role::Wallet) => {
                if !self.wallet_hello.swaps() {
                    return Err(Error::SwapsUnsupported);
                }
                self.check_not_view_only()?;
                let req = SwapPaymentRequest::decode(&body, self.app_hello.max_zat)?;
                if self.seen.contains(&req.request_id) || self.pending.contains(&req.request_id) {
                    return Err(Error::Malformed("duplicate request id"));
                }
                if self.pending.len() >= SEEN_CAP {
                    return Err(Error::Malformed("too many pending requests"));
                }
                self.remember_request(req.request_id);
                self.pending.push(req.request_id);
                self.swap_pending.push(req.request_id);
                Ok(Event::SwapPaymentRequest(req))
            }
            (T_SWAP_PAYMENT_RESULT, Role::App) => {
                let res = SwapPaymentResult::decode(&body)?;
                self.take_pending(&res.request_id, true)?;
                Ok(Event::SwapPaymentResult(res))
            }
            (T_REQUEST_STATUS_QUERY | T_TX_STATUS_QUERY, Role::Wallet) => {
                if !self.wallet_hello.queries() {
                    return Err(Error::QueriesUnsupported);
                }
                let (query_id, q, ev) = if ty == T_REQUEST_STATUS_QUERY {
                    let q = RequestStatusQuery::decode(&body)?;
                    (q.query_id, Query::Request(q.request_id), Event::RequestStatusQuery(q))
                } else {
                    let q = TxStatusQuery::decode(&body)?;
                    (q.query_id, Query::Tx(q.txids.clone()), Event::TxStatusQuery(q))
                };
                if self.queries.iter().any(|(id, _)| *id == query_id) {
                    return Err(Error::Malformed("duplicate query id"));
                }
                self.open_query(query_id, q);
                Ok(ev)
            }
            (T_REQUEST_STATUS_ANSWER, Role::App) => {
                let a = RequestStatusAnswer::decode(&body)?;
                self.close_query(&a.query_id, &Query::Request(a.request_id))?;
                Ok(Event::RequestStatus(a))
            }
            (T_TX_STATUS_ANSWER, Role::App) => {
                let a = TxStatusAnswer::decode(&body)?;
                self.close_query(&a.query_id, &Query::Tx(a.entries.iter().map(|e| e.txid).collect()))?;
                Ok(Event::TxStatus(a))
            }
            (T_ACCESS_REQUEST, Role::Wallet) => {
                if !self.wallet_hello.access() {
                    return Err(Error::AccessUnsupported);
                }
                let req = AccessRequest::decode(&body)?;
                if req.request_id == [0; 16] || self.access.open.iter().any(|(id, _)| *id == req.request_id) {
                    return Err(Error::Malformed("access request id"));
                }
                self.access.open_request(req.request_id, req.modules);
                Ok(Event::AccessRequest(req))
            }
            (T_ACCESS_GRANT, Role::App) => {
                if !self.wallet_hello.access() {
                    return Err(Error::AccessUnsupported);
                }
                let g = AccessGrant::decode(&body)?;
                let pos = self.access.check_grant(&g)?;
                self.access.apply_grant(&g, pos);
                self.drop_ungranted_queries();
                Ok(Event::AccessGrant(g))
            }
            (T_ADDRESS_QUERY | T_SIGN_IN_REQUEST | T_HISTORY_QUERY | T_CAN_PAY_QUERY, Role::Wallet) => {
                let (query_id, q, ev) = match ty {
                    T_ADDRESS_QUERY => {
                        let q = AddressQuery::decode(&body)?;
                        (q.query_id, Query::Address, Event::AddressQuery(q))
                    }
                    T_SIGN_IN_REQUEST => {
                        let q = SignInRequest::decode(&body)?;
                        (q.query_id, Query::SignIn(Box::new(q.clone()), Box::default()), Event::SignInRequest(q))
                    }
                    T_HISTORY_QUERY => {
                        let q = HistoryQuery::decode(&body)?;
                        let full = self.access.granted.contains(Modules::FULL_HISTORY);
                        (q.query_id, Query::History(q.cursor), Event::HistoryQuery { query: q, full })
                    }
                    _ => {
                        let q = CanPayQuery::decode(&body, self.app_hello.max_zat)?;
                        (q.query_id, Query::CanPay(q.zat), Event::CanPayQuery(q))
                    }
                };
                self.check_query_allowed(&q)?;
                if self.queries.iter().any(|(id, _)| *id == query_id) {
                    return Err(Error::Malformed("duplicate query id"));
                }
                self.open_query(query_id, q);
                Ok(ev)
            }
            (T_ADDRESS_ANSWER, Role::App) => {
                let a = AddressAnswer::decode(&body, self.wallet_hello.network)?;
                self.close_query(&a.query_id, &Query::Address)?;
                Ok(Event::Address(a))
            }
            (T_SIGN_IN_PART, Role::App) => {
                let p = SignInPart::decode(&body)?;
                let query_id = p.query_id;
                let pos = self.queries.iter().position(|(id, _)| *id == query_id).ok_or(Error::UnknownQuery)?;
                let Query::SignIn(req, asm) = &self.queries[pos].1 else {
                    return Err(Error::Malformed("answer does not match its query"));
                };
                // a refused part leaves the parts received so far unchanged
                let mut next = asm.clone();
                let done = next.add(req, p)?;
                match done {
                    Some(outcome) => {
                        self.queries.remove(pos);
                        Ok(Event::SignIn { query_id, outcome })
                    }
                    None => {
                        if let Query::SignIn(_, asm) = &mut self.queries[pos].1 {
                            *asm = next;
                        }
                        Ok(Event::SignInPending { query_id })
                    }
                }
            }
            (T_HISTORY_ANSWER, Role::App) => {
                let a = HistoryAnswer::decode(&body)?;
                let pos = self.queries.iter().position(|(id, _)| *id == a.query_id).ok_or(Error::UnknownQuery)?;
                if !matches!(self.queries[pos].1, Query::History(_)) {
                    return Err(Error::Malformed("answer does not match its query"));
                }
                if self.access.granted.contains(Modules::FULL_HISTORY) && a.since != self.access.since {
                    return Err(Error::Access("fullHistory answers from the grant's since"));
                }
                self.queries.remove(pos);
                Ok(Event::History(a))
            }
            (T_CAN_PAY_ANSWER, Role::App) => {
                let a = CanPayAnswer::decode(&body)?;
                let pos = self.queries.iter().position(|(id, _)| *id == a.query_id).ok_or(Error::UnknownQuery)?;
                if !matches!(self.queries[pos].1, Query::CanPay(_)) {
                    return Err(Error::Malformed("answer does not match its query"));
                }
                self.queries.remove(pos);
                Ok(Event::CanPay(a))
            }
            (
                T_PAYMENT_REQUEST
                | T_REQUEST_STATUS_QUERY
                | T_TX_STATUS_QUERY
                | T_SWAP_PAYMENT_REQUEST
                | T_ACCESS_REQUEST
                | T_ADDRESS_QUERY
                | T_SIGN_IN_REQUEST
                | T_HISTORY_QUERY
                | T_CAN_PAY_QUERY,
                Role::App,
            )
            | (
                T_PAYMENT_RESULT
                | T_REQUEST_STATUS_ANSWER
                | T_TX_STATUS_ANSWER
                | T_SWAP_PAYMENT_RESULT
                | T_ACCESS_GRANT
                | T_ADDRESS_ANSWER
                | T_SIGN_IN_PART
                | T_HISTORY_ANSWER
                | T_CAN_PAY_ANSWER,
                Role::Wallet,
            ) => {
                Err(Error::WrongDirection)
            }
            (T_REKEY_OFFER, _) => {
                if body.len() != KEM_PK_LEN {
                    return Err(Error::Malformed("rekey offer length"));
                }
                if self.role == Role::Wallet && self.rekey_sk.is_some() {
                    return Ok(Event::Ignored); // the wallet's own offer wins the tie
                }
                let (ss, ct) = crypto::kem_encaps(&body, rng)?;
                let reply = self.seal(T_REKEY_ACCEPT, &ct)?;
                self.advance_epoch(&ss, Some(SentAccept { offer: sha256(&[&body]), ct }));
                Ok(Event::Rekeyed { epoch: self.cur.e, reply: Some(reply) })
            }
            (T_REKEY_ACCEPT, _) => {
                if body.len() != KEM_CT_LEN {
                    return Err(Error::Malformed("rekey accept length"));
                }
                let sk = self.rekey_sk.as_ref().ok_or(Error::State("no rekey offered"))?;
                let ss = crypto::kem_decaps(sk, &body)?;
                self.advance_epoch(&ss, None);
                Ok(Event::Rekeyed { epoch: self.cur.e, reply: None })
            }
            _ => Err(Error::Malformed("unknown message type")),
        }
    }

    /// Sends Revoke and deletes the session keys (§5.4).
    /// Seals a Revoke and wipes the session (§5.4). While this side holds a
    /// RekeyAccept it sent (§5.3), the peer may still be in the previous
    /// epoch, unable to open a frame of this one; the Revoke is then sealed
    /// on the previous epoch's send chain, which the peer opens whether it
    /// has switched (its kept receive chain) or not (its current one).
    pub fn revoke(&mut self) -> Result<Outgoing, Error> {
        if self.revoked {
            return Err(Error::Revoked);
        }
        let out = match (&self.sent_accept, self.prev.as_mut()) {
            (Some(_), Some(prev)) => seal_in(prev, T_REVOKE, &[])?,
            _ => self.seal(T_REVOKE, &[])?,
        };
        self.wipe();
        Ok(out)
    }

    fn wipe(&mut self) {
        self.revoked = true;
        self.rekey_sk = None;
        self.rekey_offered = None;
        self.code_key = None; // Zeroizing clears it on drop
        self.pending.clear();
        self.swap_pending.clear();
        self.queries.clear();
        self.sent_accept = None;
        self.root.zeroize();
        // the old chains zeroize on drop; a revoked state keeps zeros
        self.cur = Epoch::wiped();
        self.prev = None;
    }
}

// ------------------------------------------------------------ persistence
//
// Layout (all integers big-endian): version u8 = 7, role u8, revoked u8,
// current epoch, prev flag u8 [+ previous epoch], wallet hello (u16 len + bytes),
// app hello (u16 len + bytes), pending (u16 count + 16 each), seen (u16
// count + 16 each), rekey flag u8 [+ 32-byte seed], sent_in_epoch u32,
// epoch_started flag u8 [+ u64], open queries (u16 count + each: query id
// 16, kind u8 = 0 + request id 16, or kind u8 = 1 + u16 count + 32 each),
// code key flag u8 [+ 32], rekey offered flag u8 [+ u64], sent accept flag
// u8 [+ 32-byte offer hash + 1120-byte ctR], set exactly when the previous
// epoch keeps its send chain, swap pending (u16 count + 16 each), the
// pending ids that are swap payment requests, each in pending once.
// Version 8 adds, after swap pending: access supported u32, granted u32,
// since u64, open access requests (u8 count + 16-byte id + modules u32
// each), canPay ledger (u8 count + zat u64 + time u64 each). Its open
// queries add kinds 2 address, 3 sign-in (u16 length + SignInRequest body,
// then the parts received: flag u8 [+ status u8, alg u16, parts u8, per
// part flag u8 [+ u16 length + bytes]]), 4 history (+ cursor u64), 5 canPay
// (+ zat u64). Version 7 is version 8 with no access state.
// Version 6 is version 7 without swap pending: it has no swap requests.
// Current epoch: e u32, root 32, send ck 32 mb 32 n u64, recv ck 32 mb 32
// n u64, skipped u16 count + (16 + 32) each.
// Previous epoch: e u32, send flag u8 [+ send ck 32 mb 32 n u64], recv ck
// 32 mb 32 n u64, skipped u16 count + (16 + 32) each. It has no root.
// Version 5 is version 6 with the previous epoch in the current epoch's
// layout: its root is discarded on load, and its send chain is kept only
// with a sent accept. Without a previous epoch the two layouts are equal.
// Version 4 ends after the rekey offered flag: it keeps no sent accept, so
// a re-sent offer of the accepted key is ignored as before version 5.
// Version 3 ends after the open queries: it has no request code key, so
// `request_code` is refused for it, and an outstanding offer's send time
// is taken as the first `rekey_due` or `start_rekey` time after restore.
// Version 2 is version 3; version 1 is version 2 without the open queries.
// Versions 1 and 2 kept no sent ids for an app (its seen list is empty);
// an app's seen list starts from its pending requests, the ones it can be
// sure it sent.
// The bytes hold every session secret; the host stores them only in
// Keychain/Keystore-protected storage.

const STATE_VERSION: u8 = 8;

impl Chain {
    fn write(&self, w: &mut Writer) {
        w.bytes(&self.ck).bytes(&self.mb).u64(self.n);
    }
    fn read(r: &mut Reader) -> Result<Self, Error> {
        let (ck, mb, n) = (r.array()?, r.array()?, r.u64()?);
        if n > MAX_CHAIN_N {
            return Err(Error::Malformed("chain counter"));
        }
        Ok(Chain { ck, mb, n })
    }
}

impl Epoch {
    /// The current epoch, with the session root in its layout.
    fn write_cur(&self, root: &[u8; 32], w: &mut Writer) -> Result<(), Error> {
        w.u32(self.e).bytes(root);
        self.send.as_ref().ok_or(Error::State("current epoch without a send chain"))?.write(w);
        self.write_tail(w);
        Ok(())
    }
    fn write_prev(&self, w: &mut Writer) {
        w.u32(self.e);
        match &self.send {
            Some(c) => {
                w.u8(1);
                c.write(w);
            }
            None => {
                w.u8(0);
            }
        }
        self.write_tail(w);
    }
    fn write_tail(&self, w: &mut Writer) {
        self.recv.write(w);
        w.u16(self.skipped.len() as u16);
        for (id, mk) in &self.skipped {
            w.bytes(id).bytes(mk);
        }
    }
    /// An epoch in the current epoch's layout, and its root.
    fn read_cur(r: &mut Reader) -> Result<(Self, Zeroizing<[u8; 32]>), Error> {
        let e = r.u32()?;
        // Epoch e+1 must exist for a rekey to move to.
        if e == u32::MAX {
            return Err(Error::Malformed("epoch"));
        }
        let root = Zeroizing::new(r.array()?);
        let send = Some(Chain::read(r)?);
        Ok((Self::read_tail(e, send, r)?, root))
    }
    fn read_prev(r: &mut Reader) -> Result<Self, Error> {
        let e = r.u32()?;
        let send = if read_flag(r)? { Some(Chain::read(r)?) } else { None };
        Self::read_tail(e, send, r)
    }
    fn read_tail(e: u32, send: Option<Chain>, r: &mut Reader) -> Result<Self, Error> {
        let recv = Chain::read(r)?;
        let n = r.u16()? as usize;
        if n > MAX_SKIP as usize {
            return Err(Error::Malformed("skipped count"));
        }
        let mut skipped = Vec::with_capacity(n);
        for _ in 0..n {
            skipped.push((r.array()?, r.array()?));
        }
        Ok(Epoch { e, send, recv, skipped })
    }
}

fn read_flag(r: &mut Reader) -> Result<bool, Error> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Malformed("flag")),
    }
}

fn write_ids(w: &mut Writer, ids: &[[u8; 16]]) {
    w.u16(ids.len() as u16);
    for id in ids {
        w.bytes(id);
    }
}

fn read_ids(r: &mut Reader, cap: usize) -> Result<Vec<[u8; 16]>, Error> {
    let n = r.u16()? as usize;
    if n > cap {
        return Err(Error::Malformed("id count"));
    }
    (0..n).map(|_| r.array()).collect()
}

impl Session {
    /// Serialises the whole session, secrets included.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.pending.len() > SEEN_CAP {
            return Err(Error::State("too many pending requests"));
        }
        let mut w = Writer::default();
        w.u8(STATE_VERSION);
        w.u8(match self.role {
            Role::App => 0,
            Role::Wallet => 1,
        });
        w.u8(self.revoked as u8);
        self.cur.write_cur(&self.root, &mut w)?;
        match &self.prev {
            Some(p) => {
                w.u8(1);
                p.write_prev(&mut w);
            }
            None => {
                w.u8(0);
            }
        }
        let wh = self.wallet_hello.encode()?;
        w.u16(wh.len() as u16).bytes(&wh);
        let ah = self.app_hello.encode()?;
        w.u16(ah.len() as u16).bytes(&ah);
        write_ids(&mut w, &self.pending);
        write_ids(&mut w, &self.seen);
        match &self.rekey_sk {
            Some(sk) => {
                w.u8(1).bytes(sk.seed());
            }
            None => {
                w.u8(0);
            }
        }
        w.u32(self.sent_in_epoch);
        match self.epoch_started {
            Some(t) => {
                w.u8(1).u64(t);
            }
            None => {
                w.u8(0);
            }
        }
        w.u16(self.queries.len() as u16);
        for (id, q) in &self.queries {
            w.bytes(id);
            match q {
                Query::Request(rid) => {
                    w.u8(0).bytes(rid);
                }
                Query::Tx(txids) => {
                    w.u8(1).u16(txids.len() as u16);
                    for t in txids {
                        w.bytes(t);
                    }
                }
                Query::Address => {
                    w.u8(2);
                }
                Query::SignIn(req, asm) => {
                    let b = req.encode()?;
                    w.u8(3).u16(b.len() as u16).bytes(&b);
                    asm.write(&mut w);
                }
                Query::History(cursor) => {
                    w.u8(4).u64(*cursor);
                }
                Query::CanPay(zat) => {
                    w.u8(5).u64(*zat);
                }
            }
        }
        match &self.code_key {
            Some(k) => {
                w.u8(1).bytes(&k[..]);
            }
            None => {
                w.u8(0);
            }
        }
        match self.rekey_offered {
            Some(t) => {
                w.u8(1).u64(t);
            }
            None => {
                w.u8(0);
            }
        }
        match &self.sent_accept {
            Some(a) => {
                w.u8(1).bytes(&a.offer).bytes(&a.ct);
            }
            None => {
                w.u8(0);
            }
        }
        write_ids(&mut w, &self.swap_pending);
        self.access.write(&mut w);
        Ok(Zeroizing::new(std::mem::take(&mut w.0)))
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let version = r.u8()?;
        if !(1..=STATE_VERSION).contains(&version) {
            return Err(Error::Malformed("state version"));
        }
        let role = match r.u8()? {
            0 => Role::App,
            1 => Role::Wallet,
            _ => return Err(Error::Malformed("role")),
        };
        let revoked = read_flag(&mut r)?;
        let (cur, root) = Epoch::read_cur(&mut r)?;
        let mut prev = match (read_flag(&mut r)?, version >= 6) {
            (false, _) => None,
            (true, true) => Some(Epoch::read_prev(&mut r)?),
            (true, false) => Some(Epoch::read_cur(&mut r)?.0), // its root drops here, zeroized
        };
        let n = r.u16()? as usize;
        let wallet_hello = WalletHello::decode(r.take(n)?)?;
        let n = r.u16()? as usize;
        let app_hello = AppHello::decode(r.take(n)?, wallet_hello.caps)?;
        let pending = read_ids(&mut r, SEEN_CAP)?;
        let mut seen = read_ids(&mut r, SEEN_CAP)?;
        if role == Role::App && version < 3 {
            seen.extend(pending.iter().filter(|p| !seen.contains(p)).copied().collect::<Vec<_>>());
            let excess = seen.len().saturating_sub(SEEN_CAP);
            seen.drain(..excess);
        }
        let rekey_sk = if read_flag(&mut r)? { Some(KemSecret::from_seed(r.array()?)) } else { None };
        let sent_in_epoch = r.u32()?;
        let epoch_started = if read_flag(&mut r)? { Some(r.u64()?) } else { None };
        let mut queries = Vec::new();
        if version >= 2 {
            let n = r.u16()? as usize;
            if n > MAX_QUERIES {
                return Err(Error::Malformed("query count"));
            }
            for _ in 0..n {
                let id: [u8; 16] = r.array()?;
                let q = match r.u8()? {
                    0 => Query::Request(r.array()?),
                    1 => {
                        let k = r.u16()? as usize;
                        if k == 0 || k > MAX_QUERY_TXIDS {
                            return Err(Error::Malformed("txid count"));
                        }
                        Query::Tx((0..k).map(|_| r.array()).collect::<Result<_, _>>()?)
                    }
                    2 if version >= 8 => Query::Address,
                    3 if version >= 8 => {
                        let n = r.u16()? as usize;
                        let req = SignInRequest::decode(r.take(n)?)?;
                        if req.query_id != id {
                            return Err(Error::Malformed("sign-in query id"));
                        }
                        Query::SignIn(Box::new(req), Box::new(SignInAssembly::read(&mut r)?))
                    }
                    4 if version >= 8 => Query::History(r.u64()?),
                    5 if version >= 8 => Query::CanPay(r.u64()?),
                    _ => return Err(Error::Malformed("query kind")),
                };
                if queries.iter().any(|(q, _)| *q == id) {
                    return Err(Error::Malformed("duplicate query id"));
                }
                queries.push((id, q));
            }
        }
        let (code_key, rekey_offered) = if version >= 4 {
            let k = if read_flag(&mut r)? { Some(Zeroizing::new(r.array()?)) } else { None };
            let t = if read_flag(&mut r)? { Some(r.u64()?) } else { None };
            (k, t)
        } else {
            (None, None)
        };
        let sent_accept = if version >= 5 && read_flag(&mut r)? {
            Some(SentAccept { offer: r.array()?, ct: r.array()? })
        } else {
            None
        };
        let swap_pending = if version >= 7 { read_ids(&mut r, SEEN_CAP)? } else { Vec::new() };
        let access = if version >= 8 { AccessState::read(&mut r)? } else { AccessState::default() };
        r.finish()?;
        for (i, id) in swap_pending.iter().enumerate() {
            if !pending.contains(id) || swap_pending[..i].contains(id) {
                return Err(Error::Malformed("swap pending id not pending once"));
            }
        }
        if sent_accept.is_some() && prev.is_none() {
            return Err(Error::Malformed("sent accept without a previous epoch"));
        }
        if version < 6
            && sent_accept.is_none()
            && let Some(p) = &mut prev
        {
            p.send = None; // only copies of a sent accept use it
        }
        if prev.as_ref().is_some_and(|p| p.send.is_some() != sent_accept.is_some()) {
            return Err(Error::Malformed("previous send chain and sent accept disagree"));
        }
        if queries.iter().any(|(_, q)| !q.module().is_empty() && !access.granted.intersects(q.module())) {
            return Err(Error::Malformed("open query of a module not granted"));
        }
        if app_hello.max_zat == 0 && !pending.is_empty() {
            return Err(Error::Malformed("payment request in a view-only session"));
        }
        if rekey_offered.is_some() && rekey_sk.is_none() {
            return Err(Error::Malformed("rekey time without an offer"));
        }
        if prev.as_ref().is_some_and(|p| p.e.checked_add(1) != Some(cur.e)) {
            return Err(Error::Malformed("previous epoch number"));
        }
        Ok(Session {
            role,
            root,
            cur,
            prev,
            wallet_hello,
            app_hello,
            revoked,
            pending,
            swap_pending,
            seen,
            rekey_sk,
            rekey_offered,
            code_key,
            sent_in_epoch,
            epoch_started,
            queries,
            sent_accept,
            access,
        })
    }
}
