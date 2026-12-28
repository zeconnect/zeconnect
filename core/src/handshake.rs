//! Pairing handshake (docs/CONNECT.md §3–§4): pqNK over X-Wing, with a psk.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::{block, unblock};
use crate::crypto::{
    self, Entropy, FRAME_LEN, KEM_CT_LEN, KEM_PK_LEN, KemSecret, TAG_LEN, hkdf, hkdf_expand,
    hkdf_extract, sha256,
};
use crate::messages::{AppHello, WalletHello, check_link_prefix};
use crate::offer::{MAX_SKEW_SECS, MAX_TTL_SECS, Offer, Route, commit_to};
use crate::session::{Role, Session};
use crate::{Error, Outgoing};

pub const MSG1_BLOCK: usize = 1712;
pub const MSG2_BLOCK: usize = 2912;
pub const MSG0_PT: usize = FRAME_LEN - TAG_LEN;
/// Length of each side's confirmation-code nonce (§4.4).
pub const NONCE_LEN: usize = 32;

/// Message 1's plaintext: pkE, the wallet's code nonce and the hello block.
const PT1_LEN: usize = KEM_PK_LEN + NONCE_LEN + MSG1_BLOCK;

const _: () = assert!(KEM_CT_LEN + PT1_LEN + TAG_LEN == FRAME_LEN);
const _: () = assert!(KEM_CT_LEN + TAG_LEN + NONCE_LEN + MSG2_BLOCK + TAG_LEN == FRAME_LEN);

/// A's commitment to its code nonce, sent in message 0 (§4.1).
fn nonce_commit(n_a: &[u8]) -> [u8; 32] {
    crypto::sha256(&[b"zeconnect/v1/sas-commit", n_a])
}

/// The confirmation-code input (§4.4): both KEM public keys and both
/// nonces, all fixed before A reveals its nonce.
fn sas_of(pk_a: &[u8], pk_e: &[u8], n_a: &[u8], n_w: &[u8]) -> [u8; 32] {
    crypto::sha256(&[b"zeconnect/v1/sas", pk_a, pk_e, n_a, n_w])
}

pub fn handshake_id(psk: &[u8; 32], i: u8) -> [u8; 16] {
    let prk = hkdf_extract(b"zeconnect/v1/mailbox", psk);
    hkdf_expand(&prk, &[b'h', b's', i])
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Transcript {
    h: [u8; 32],
    ck: [u8; 32],
    k: [u8; 32],
    n: u64,
}

impl Transcript {
    fn new(offer_bytes: &[u8], pk_a: &[u8], psk: &[u8; 32]) -> Self {
        let h = sha256(&[b"zeconnect/v1/handshake"]);
        let mut t = Transcript { h, ck: h, k: [0; 32], n: 0 };
        t.mix_hash(offer_bytes);
        t.mix_hash(pk_a);
        t.mix_key(psk);
        t
    }
    fn mix_hash(&mut self, x: &[u8]) {
        self.h = sha256(&[&self.h, x]);
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let out: Zeroizing<[u8; 64]> = hkdf(&self.ck, ikm, b"");
        self.ck.copy_from_slice(&out[..32]);
        self.k.copy_from_slice(&out[32..]);
        self.n = 0;
    }
    fn seal(&mut self, pt: &[u8]) -> Vec<u8> {
        let c = crypto::seal(&self.k, self.n, &self.h, pt);
        self.n += 1;
        self.mix_hash(&c);
        c
    }
    fn open(&mut self, c: &[u8]) -> Result<Vec<u8>, Error> {
        let pt = crypto::open(&self.k, self.n, &self.h, c)?;
        self.n += 1;
        self.mix_hash(c);
        Ok(pt)
    }
    /// (root, code key) (§4.4), each wiped when dropped.
    fn split(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let out: Zeroizing<[u8; 64]> = hkdf(&self.ck, b"", b"zeconnect/v1/split");
        let (mut root, mut code_key) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
        root.copy_from_slice(&out[..32]);
        code_key.copy_from_slice(&out[32..]);
        (root, code_key)
    }
}

/// The return of a pairing of §2.2: `"zeconnect1r:" || base64url(ret)`,
/// `ret = H("zeconnect/v1/handoff-return" || sas)`.
pub fn handoff_return_text(sas: &[u8; 32]) -> String {
    use base64::Engine;
    let ret = sha256(&[b"zeconnect/v1/handoff-return", sas]);
    format!("{RETURN_TEXT_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ret))
}

pub const RETURN_TEXT_PREFIX: &str = "zeconnect1r:";
/// 12 prefix characters + 43 for 32 bytes in unpadded base64url.
pub const RETURN_TEXT_LEN: usize = 55;
const _: () = assert!(RETURN_TEXT_PREFIX.len() + (32usize * 8).div_ceil(6) == RETURN_TEXT_LEN);

/// Whether `received` is the session's `ret_text` (§2.2), compared without
/// an early exit.
pub fn handoff_return_matches(expected: &str, received: &str) -> bool {
    let (e, r) = (expected.as_bytes(), received.as_bytes());
    if e.len() != r.len() {
        return false;
    }
    e.iter().zip(r).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The text of a wake (§2.2): it hands the turn to the other side, which
/// then reads the mailbox for its pairing in progress. It carries no value.
pub const WAKE_TEXT: &str = "zeconnect1w";

/// The link that wakes the side claiming `link` (§2.2):
/// `link || "#" || wake_text`. W opens it with A's `return_link` from
/// message 0; A opens it with W's `link_prefix`.
pub fn handoff_wake_link(link: &str) -> String {
    format!("{link}#{WAKE_TEXT}")
}

/// Whether `url`, delivered through `link`, is exactly a wake (§2.2).
pub fn handoff_wake_matches(link: &str, url: &str) -> bool {
    url.strip_prefix(link).and_then(|r| r.strip_prefix('#')) == Some(WAKE_TEXT)
}

/// The link W opens on iOS (§2.2): `return_link || "#" || ret_text`.
pub fn handoff_return_link(return_link: &str, ret_text: &str) -> String {
    format!("{return_link}#{ret_text}")
}

/// Whether `url`, delivered to A through its link, is exactly
/// `return_link || "#" || expected` (§2.2).
pub fn handoff_return_link_matches(return_link: &str, expected: &str, url: &str) -> bool {
    match url.strip_prefix(return_link).and_then(|r| r.strip_prefix('#')) {
        Some(ret) => handoff_return_matches(expected, ret),
        None => false,
    }
}

/// Six-digit confirmation code (§4.4).
pub fn confirmation_code(sas: &[u8; 32]) -> String {
    let v = u32::from_be_bytes(sas[..4].try_into().unwrap()) % 1_000_000;
    format!("{v:06}")
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_msg0_key(psk: &[u8; 32]) -> [u8; 32] {
    *msg0_key(psk)
}

/// The message 0 key, wiped when dropped.
pub(crate) fn msg0_key(psk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    hkdf(b"zeconnect/v1/msg0", psk, b"")
}

/// A completed pairing.
pub struct Paired<H> {
    pub session: Session,
    pub peer_hello: H,
    pub confirmation_code: String,
    /// `ret_text` when this is a pairing of §2.2 (A sent `return_link`):
    /// A confirms on it in place of the code; W returns it only after the
    /// person approves. `None` otherwise.
    pub handoff_return: Option<String>,
}

// ---------------------------------------------------------------- app side

pub struct AppPairing {
    offer: Offer,
    offer_bytes: Zeroizing<Vec<u8>>,
    sk_a: Option<KemSecret>,
    pk_a: [u8; KEM_PK_LEN],
    pub(crate) n_a: Zeroizing<[u8; NONCE_LEN]>,
    app_hello: AppHello,
}

impl AppPairing {
    /// Creates an offer valid for `ttl_secs` (1..=300) and message 0.
    pub fn new(
        route: &Route,
        app_hello: AppHello,
        now: u64,
        ttl_secs: u64,
        rng: &mut dyn Entropy,
    ) -> Result<(Self, Outgoing), Error> {
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err(Error::State("offer lifetime must be 1..=300 s"));
        }
        app_hello.encode()?;
        let mut psk = [0u8; 32];
        rng.fill(&mut psk);
        let (sk_a, pk_a) = crypto::kem_keygen(rng);
        let offer = Offer {
            psk,
            commit: commit_to(&pk_a),
            expiry: now.checked_add(ttl_secs).ok_or(Error::State("clock"))?,
            relay: route.relay.clone(),
            ohttp_relay: route.ohttp_relay.clone(),
            keys_hash: route.keys_hash,
            app_name: app_hello.app_name.clone(),
        };
        let offer_bytes = offer.encode()?;
        let id0 = handshake_id(&psk, 0);
        let mut n_a = Zeroizing::new([0u8; NONCE_LEN]);
        rng.fill(&mut n_a[..]);
        let mut pt = pk_a.to_vec();
        pt.extend_from_slice(&nonce_commit(&n_a[..]));
        // §4.1: a pairing of §2.2 names A's return link in message 0 too, so
        // W can wake A before it reads the AppHello; otherwise all zeros.
        let link = app_hello.return_link.as_deref().unwrap_or("");
        pt.extend_from_slice(&block(MSG0_PT - KEM_PK_LEN - 32, link.as_bytes())?);
        let frame = crypto::seal(&msg0_key(&psk), 0, &id0, &pt);
        psk.zeroize();
        let me = AppPairing { offer, offer_bytes, sk_a: Some(sk_a), pk_a, n_a, app_hello };
        Ok((me, Outgoing { id: id0, frame }))
    }

    pub fn offer_text(&self) -> Result<String, Error> {
        self.offer.to_text()
    }

    pub fn expiry(&self) -> u64 {
        self.offer.expiry
    }

    /// Mailbox id to poll for message 1.
    pub fn msg1_id(&self) -> [u8; 16] {
        handshake_id(&self.offer.psk, 1)
    }

    /// Accepts message 1; returns the session and message 2. A frame that
    /// fails leaves the pairing usable; success consumes it.
    pub fn on_msg1(
        &mut self,
        frame: &[u8],
        now: u64,
        rng: &mut dyn Entropy,
    ) -> Result<(Paired<WalletHello>, Outgoing), Error> {
        self.on_msg1_inner(frame, now, rng, None)
    }

    /// [`AppPairing::on_msg1`] sealing `block2` in place of the blocked
    /// AppHello: the wallet's message 2 parser then reads arbitrary bytes.
    #[cfg(feature = "fuzzing")]
    pub fn fuzz_on_msg1(
        &mut self,
        frame: &[u8],
        now: u64,
        rng: &mut dyn Entropy,
        block2: &[u8; MSG2_BLOCK],
    ) -> Result<(Paired<WalletHello>, Outgoing), Error> {
        self.on_msg1_inner(frame, now, rng, Some(block2))
    }

    fn on_msg1_inner(
        &mut self,
        frame: &[u8],
        now: u64,
        rng: &mut dyn Entropy,
        block2: Option<&[u8; MSG2_BLOCK]>,
    ) -> Result<(Paired<WalletHello>, Outgoing), Error> {
        let sk_a = self.sk_a.as_ref().ok_or(Error::State("offer already used"))?;
        if now > self.offer.expiry {
            return Err(Error::Expired);
        }
        if frame.len() != FRAME_LEN {
            return Err(Error::Malformed("frame length"));
        }
        let (ct1, c1) = frame.split_at(KEM_CT_LEN);
        let mut t = Transcript::new(&self.offer_bytes, &self.pk_a, &self.offer.psk);
        t.mix_hash(ct1);
        let ss1 = crypto::kem_decaps(sk_a, ct1)?;
        t.mix_key(&*ss1);
        let pt = t.open(c1)?;
        let (pk_e, rest) = pt.split_at(KEM_PK_LEN);
        let (n_w, blk) = rest.split_at(NONCE_LEN);
        crypto::kem_check_public(pk_e)?;
        let wallet_hello = WalletHello::decode(unblock(blk)?)?;
        // §6.1: no return_link to a wallet without bit 5; the pairing then
        // falls back to the code of §4.4.
        // ACCESS §3: a view-only AppHello goes only to a wallet that takes it.
        if self.app_hello.max_zat == 0 && !wallet_hello.view_only() {
            return Err(Error::AccessUnsupported);
        }
        let mut app_hello = self.app_hello.clone();
        if !wallet_hello.handoff_return() {
            app_hello.return_link = None;
        }

        let (ss2, ct2) = crypto::kem_encaps(pk_e, rng)?;
        let mut frame2 = t.seal(&ct2);
        t.mix_key(&*ss2);
        let mut pt2 = self.n_a.to_vec();
        match block2 {
            Some(b) => pt2.extend_from_slice(b),
            None => pt2.extend_from_slice(&block(MSG2_BLOCK, &app_hello.encode()?)?),
        }
        frame2.extend_from_slice(&t.seal(&pt2));
        debug_assert_eq!(frame2.len(), FRAME_LEN);
        let (root, code_key) = t.split();
        let sas = sas_of(&self.pk_a, pk_e, &self.n_a[..], n_w);

        self.sk_a = None; // consumed; KemSecret zeroizes on drop
        let id2 = handshake_id(&self.offer.psk, 2);
        let handoff_return = app_hello.return_link.as_ref().map(|_| handoff_return_text(&sas));
        let session = Session::new(Role::App, root, code_key, wallet_hello.clone(), app_hello);
        Ok((
            Paired { session, peer_hello: wallet_hello, confirmation_code: confirmation_code(&sas), handoff_return },
            Outgoing { id: id2, frame: frame2 },
        ))
    }
}

// ------------------------------------------------------------- wallet side

// One per pairing in progress, so the size of AwaitMsg2 costs nothing.
#[allow(clippy::large_enum_variant)]
enum WalletState {
    AwaitMsg0,
    AwaitMsg2 { t: Transcript, sk_e: KemSecret, pk_a: Vec<u8>, pk_e: Vec<u8>, c_a: [u8; 32], n_w: [u8; NONCE_LEN] },
    Done,
}

pub struct WalletPairing {
    offer: Offer,
    offer_bytes: Zeroizing<Vec<u8>>,
    wallet_hello: WalletHello,
    state: WalletState,
    /// `link` of message 0 (§4.1): A's return link in a pairing of §2.2.
    msg0_link: Option<String>,
}

impl WalletPairing {
    pub fn from_offer_text(text: &str, now: u64, wallet_hello: WalletHello) -> Result<Self, Error> {
        let (offer, offer_bytes) = Offer::from_text(text)?;
        if now > offer.expiry {
            return Err(Error::Expired);
        }
        if offer.expiry - now > MAX_TTL_SECS + MAX_SKEW_SECS {
            return Err(Error::Malformed("offer expiry too far ahead"));
        }
        wallet_hello.encode()?;
        Ok(WalletPairing { offer, offer_bytes, wallet_hello, state: WalletState::AwaitMsg0, msg0_link: None })
    }

    /// Display name from the offer; not authenticated.
    pub fn app_name(&self) -> &str {
        &self.offer.app_name
    }
    /// Where to reach the mailbox, from the offer.
    pub fn route(&self) -> Route {
        self.offer.route()
    }
    /// The offer's expiry (unix seconds): every handshake frame after it is
    /// refused (§2).
    pub fn expiry(&self) -> u64 {
        self.offer.expiry
    }
    /// The link that wakes A once message 1 is stored (§2.2):
    /// `return_link || "#" || wake_text` with the return link of message 0.
    /// `None` before message 0, when message 0 named no link, or when this
    /// wallet does not take §2.2 (bit 5 clear).
    pub fn wake_link(&self) -> Option<String> {
        if !self.wallet_hello.handoff_return() {
            return None;
        }
        self.msg0_link.as_deref().map(handoff_wake_link)
    }
    pub fn msg0_id(&self) -> [u8; 16] {
        handshake_id(&self.offer.psk, 0)
    }
    pub fn msg2_id(&self) -> [u8; 16] {
        handshake_id(&self.offer.psk, 2)
    }

    /// Checks A's key against the offer; returns message 1. Refused after
    /// the offer's expiry at `now` (unix seconds, §2).
    pub fn on_msg0(&mut self, frame: &[u8], now: u64, rng: &mut dyn Entropy) -> Result<Outgoing, Error> {
        self.on_msg0_inner(frame, now, rng, None)
    }

    /// [`WalletPairing::on_msg0`] sealing `pt1` in place of `pkE` and the
    /// blocked WalletHello: the app's message 1 parser then reads arbitrary
    /// bytes.
    #[cfg(feature = "fuzzing")]
    pub fn fuzz_on_msg0(
        &mut self,
        frame: &[u8],
        now: u64,
        rng: &mut dyn Entropy,
        pt1: &[u8; PT1_LEN],
    ) -> Result<Outgoing, Error> {
        self.on_msg0_inner(frame, now, rng, Some(pt1))
    }

    fn on_msg0_inner(
        &mut self,
        frame: &[u8],
        now: u64,
        rng: &mut dyn Entropy,
        pt1_override: Option<&[u8; PT1_LEN]>,
    ) -> Result<Outgoing, Error> {
        if !matches!(self.state, WalletState::AwaitMsg0) {
            return Err(Error::State("message 0 already processed"));
        }
        if now > self.offer.expiry {
            return Err(Error::Expired);
        }
        if frame.len() != FRAME_LEN {
            return Err(Error::Malformed("frame length"));
        }
        let psk = Zeroizing::new(self.offer.psk);
        let pt = crypto::open(&msg0_key(&psk), 0, &handshake_id(&psk, 0), frame)?;
        let (pk_a, rest) = pt.split_at(KEM_PK_LEN);
        let (c_a, blk) = rest.split_at(32);
        let link = unblock(blk).map_err(|_| Error::Malformed("message 0 padding"))?;
        let msg0_link = if link.is_empty() {
            None
        } else {
            let link = core::str::from_utf8(link).map_err(|_| Error::Malformed("link_prefix"))?;
            check_link_prefix(link)?;
            Some(link.to_string())
        };
        if commit_to(pk_a) != self.offer.commit {
            return Err(Error::CommitMismatch);
        }
        crypto::kem_check_public(pk_a)?;

        let mut t = Transcript::new(&self.offer_bytes, pk_a, &psk);
        let (ss1, ct1) = crypto::kem_encaps(pk_a, rng)?;
        t.mix_hash(&ct1);
        t.mix_key(&*ss1);
        let (sk_e, pk_e) = crypto::kem_keygen(rng);
        let mut n_w = [0u8; NONCE_LEN];
        rng.fill(&mut n_w);
        let pt1 = match pt1_override {
            Some(p) => p.to_vec(),
            None => {
                let mut pt1 = pk_e.to_vec();
                pt1.extend_from_slice(&n_w);
                pt1.extend_from_slice(&block(MSG1_BLOCK, &self.wallet_hello.encode()?)?);
                pt1
            }
        };
        let mut frame1 = ct1.to_vec();
        frame1.extend_from_slice(&t.seal(&pt1));
        debug_assert_eq!(frame1.len(), FRAME_LEN);
        let c_a: [u8; 32] = c_a.try_into().unwrap();
        self.state = WalletState::AwaitMsg2 { t, sk_e, pk_a: pk_a.to_vec(), pk_e: pk_e.to_vec(), c_a, n_w };
        self.msg0_link = msg0_link;
        Ok(Outgoing { id: handshake_id(&psk, 1), frame: frame1 })
    }

    /// Accepts message 2. A frame that fails leaves the pairing waiting;
    /// after the offer's expiry at `now` every frame is refused (§2).
    pub fn on_msg2(&mut self, frame: &[u8], now: u64) -> Result<Paired<AppHello>, Error> {
        let WalletState::AwaitMsg2 { t, sk_e, pk_a, pk_e, c_a, n_w } = &self.state else {
            return Err(Error::State("not waiting for message 2"));
        };
        if now > self.offer.expiry {
            return Err(Error::Expired);
        }
        if frame.len() != FRAME_LEN {
            return Err(Error::Malformed("frame length"));
        }
        let mut t = t.clone();
        let (c2a, c2b) = frame.split_at(KEM_CT_LEN + TAG_LEN);
        let ct2 = t.open(c2a)?;
        let ss2 = crypto::kem_decaps(sk_e, &ct2)?;
        t.mix_key(&*ss2);
        let pt2 = t.open(c2b)?;
        let (n_a, blk) = pt2.split_at(NONCE_LEN);
        if nonce_commit(n_a) != *c_a {
            return Err(Error::CommitMismatch);
        }
        let app_hello = AppHello::decode(unblock(blk)?, self.wallet_hello.caps)?;
        // §2.2: the AppHello names the link message 0 named, which W may
        // already have woken.
        if self.wallet_hello.handoff_return() && app_hello.return_link != self.msg0_link {
            return Err(Error::Malformed("return_link differs from message 0"));
        }
        let (root, code_key) = t.split();
        let sas = sas_of(pk_a, pk_e, n_a, n_w);
        self.state = WalletState::Done;
        let handoff_return = app_hello.return_link.as_ref().map(|_| handoff_return_text(&sas));
        let session = Session::new(Role::Wallet, root, code_key, self.wallet_hello.clone(), app_hello.clone());
        Ok(Paired { session, peer_hello: app_hello, confirmation_code: confirmation_code(&sas), handoff_return })
    }
}
