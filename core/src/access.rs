//! Access modules (docs/ACCESS.md): bodies of types 0x40..=0x49, the module
//! and sign-in algorithm registries, the sign-in key derivation, statement,
//! signature and part split, and the `canPay` rate limit.
//!
//! Every module is independent: a bit in [`Modules`], its own bodies, and its
//! own rules. A module bit that one side does not implement is never granted
//! and is never a reason to refuse (ACCESS §2.2).

use libcrux_ml_dsa::{
    ml_dsa_44, ml_dsa_65, ml_dsa_87, MLDSASignature, MLDSAVerificationKey, KEY_GENERATION_RANDOMNESS_SIZE,
    SIGNING_RANDOMNESS_SIZE,
};
use zcash_address::unified::{self, Container, Receiver};
use zcash_address::{ConversionError, TryFromAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zeroize::{Zeroize, Zeroizing};
use zip32::registered::{PathElement, SecretKey};
use zip32::ChildIndex;

use crate::codec::{Reader, Writer};
use crate::messages::{Network, MAX_MONEY_ZAT};
use crate::Error;

/// The WalletHello capabilities of ACCESS §1, defined with the others.
pub use crate::messages::{CAP_ACCESS, CAP_VIEW_ONLY};

/// At most this many AccessRequests are open on each side (ACCESS §2.2).
pub const MAX_OPEN_ACCESS_REQUESTS: usize = 4;
/// Longest `address` in an AddressAnswer, bytes (ACCESS §4).
pub const ADDRESS_MAX: usize = 512;
/// Origin length bounds in a SignInRequest, bytes (ACCESS §5).
pub const ORIGIN_MIN: usize = 8;
pub const ORIGIN_MAX: usize = 256;
/// Most algorithms a SignInRequest names (ACCESS §5).
pub const SIGN_IN_MAX_ALGS: usize = 8;
/// Longest a sign-in statement is valid: `expires` - `issued_at`, seconds (ACCESS §5.3).
pub const SIGN_IN_MAX_VALIDITY: u64 = 24 * 3600;
/// Largest `bytes` of one SignInPart (ACCESS §5.1): with the other fields and
/// the type byte, 4024 of the 4077 a frame body holds (CONNECT §5.2).
pub const SIGN_IN_PART_MAX: usize = 4000;
/// Most parts of one sign-in answer (ACCESS §5.1).
pub const SIGN_IN_MAX_PARTS: usize = 255;
/// FIPS 204 context string of every sign-in signature (ACCESS §5.3).
pub const SIGN_IN_CONTEXT: &[u8] = b"zeconnect/v1/sign-in";
/// ZIP 32 `ContextString` of the sign-in key tree (ACCESS §5.2).
pub const SIGN_IN_KEY_CONTEXT: &[u8] = b"zeconnect sign-in";
/// ZIP 32 `ZipNumber` of the sign-in key tree (ACCESS §5.2). Provisional:
/// ACCESS.md has no ZIP number yet, and keys change when it is assigned.
pub const SIGN_IN_ZIP_NUMBER: u16 = 0;
/// Most entries in one HistoryAnswer (ACCESS §6).
pub const HISTORY_PAGE_MAX: usize = 60;
/// Distinct `zat` values W answers yes or no to in any window (ACCESS §8).
pub const CAN_PAY_VALUES: usize = 4;
/// The `canPay` window, seconds (ACCESS §8).
pub const CAN_PAY_WINDOW: u64 = 24 * 3600;

/// A set of access modules (ACCESS §2.1). Any u32 is a valid set: bits this
/// implementation does not know are carried, never refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Modules(u32);

impl Modules {
    pub const NONE: Modules = Modules(0);
    pub const ADDRESS: Modules = Modules(1 << 0);
    pub const SIGN_IN: Modules = Modules(1 << 1);
    pub const APP_HISTORY: Modules = Modules(1 << 2);
    pub const CAN_PAY: Modules = Modules(1 << 3);
    pub const FULL_HISTORY: Modules = Modules(1 << 4);
    /// Every module this implementation knows.
    pub const KNOWN: Modules = Modules(0b1_1111);

    pub const fn from_bits(bits: u32) -> Self {
        Modules(bits)
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    /// True when every module of `other` is in `self`.
    pub const fn contains(self, other: Modules) -> bool {
        self.0 & other.0 == other.0
    }
    /// True when any module of `other` is in `self`.
    pub const fn intersects(self, other: Modules) -> bool {
        self.0 & other.0 != 0
    }
    pub const fn union(self, other: Modules) -> Modules {
        Modules(self.0 | other.0)
    }
    pub const fn intersection(self, other: Modules) -> Modules {
        Modules(self.0 & other.0)
    }
    pub const fn difference(self, other: Modules) -> Modules {
        Modules(self.0 & !other.0)
    }
    /// The modules whose messages are HistoryQuery and HistoryAnswer.
    pub const HISTORY: Modules = Modules(Self::APP_HISTORY.0 | Self::FULL_HISTORY.0);
}

/// AccessRequest (0x40): A asks for `modules` (ACCESS §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessRequest {
    pub request_id: [u8; 16],
    pub modules: Modules,
}

impl AccessRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(&self.request_id).u32(self.modules.bits());
        w.0
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let request_id = r.array()?;
        let modules = Modules::from_bits(r.u32()?);
        r.finish()?;
        Ok(AccessRequest { request_id, modules })
    }
}

/// AccessGrant (0x41): the whole set of modules granted to the session
/// (ACCESS §2). An all-zero `request_id` reports a withdrawal (ACCESS §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessGrant {
    pub request_id: [u8; 16],
    pub supported: Modules,
    pub granted: Modules,
    /// Unix seconds: `fullHistory`'s start when it is granted, else 0 (ACCESS §7).
    pub since: u64,
}

impl AccessGrant {
    /// `granted` within `supported`, and `since` set exactly with `fullHistory`.
    pub fn check(&self) -> Result<(), Error> {
        if !self.supported.contains(self.granted) {
            return Err(Error::Access("a granted module is not supported"));
        }
        if self.granted.contains(Modules::FULL_HISTORY) != (self.since != 0) {
            return Err(Error::Access("since is set exactly when fullHistory is granted"));
        }
        Ok(())
    }
    pub fn is_withdrawal(&self) -> bool {
        self.request_id == [0; 16]
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.bytes(&self.request_id).u32(self.supported.bits()).u32(self.granted.bits()).u64(self.since);
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let g = AccessGrant {
            request_id: r.array()?,
            supported: Modules::from_bits(r.u32()?),
            granted: Modules::from_bits(r.u32()?),
            since: r.u64()?,
        };
        r.finish()?;
        g.check()?;
        Ok(g)
    }
}

/// A body that is only a `query_id`: AddressQuery (0x42).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressQuery {
    pub query_id: [u8; 16],
}

impl AddressQuery {
    pub fn encode(&self) -> Vec<u8> {
        self.query_id.to_vec()
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        r.finish()?;
        Ok(AddressQuery { query_id })
    }
}

/// AddressAnswer (0x43): the session's own address (ACCESS §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressAnswer {
    pub query_id: [u8; 16],
    pub address: String,
}

impl AddressAnswer {
    pub fn encode(&self, network: Network) -> Result<Vec<u8>, Error> {
        check_session_address(&self.address, network)?;
        let mut w = Writer::default();
        w.bytes(&self.query_id).str16(&self.address, 1, ADDRESS_MAX)?;
        Ok(w.0)
    }
    pub fn decode(b: &[u8], network: Network) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        let address = r.str16(1, ADDRESS_MAX)?;
        r.finish()?;
        check_session_address(&address, network)?;
        Ok(AddressAnswer { query_id, address })
    }
}

/// A Unified Address with at least one shielded receiver and no transparent one.
struct ShieldedUnified;

impl TryFromAddress for ShieldedUnified {
    type Error = &'static str;

    fn try_from_unified(_: NetworkType, ua: unified::Address) -> Result<Self, ConversionError<Self::Error>> {
        let items = ua.items();
        if items.iter().any(|r| matches!(r, Receiver::P2pkh(_) | Receiver::P2sh(_))) {
            return Err(ConversionError::User("transparent receiver"));
        }
        if items.iter().any(|r| matches!(r, Receiver::Orchard(_) | Receiver::Sapling(_))) {
            Ok(ShieldedUnified)
        } else {
            Err(ConversionError::User("no shielded receiver"))
        }
    }
}

/// ACCESS §4: a Unified Address for `network` with no transparent receiver.
pub fn check_session_address(addr: &str, network: Network) -> Result<(), Error> {
    let nt = match network {
        Network::Main => NetworkType::Main,
        Network::Test => NetworkType::Test,
        Network::Regtest => NetworkType::Regtest,
    };
    let parsed = ZcashAddress::try_from_encoded(addr).map_err(|_| Error::NotShielded)?;
    match parsed.convert_if_network::<ShieldedUnified>(nt) {
        Ok(ShieldedUnified) => Ok(()),
        Err(ConversionError::IncorrectNetwork { .. }) => Err(Error::WrongNetwork),
        Err(_) => Err(Error::NotShielded),
    }
}

/// A registered sign-in algorithm (ACCESS §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignInAlg {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl SignInAlg {
    /// Every algorithm this implementation signs and verifies with.
    pub const ALL: [SignInAlg; 3] = [SignInAlg::MlDsa44, SignInAlg::MlDsa65, SignInAlg::MlDsa87];

    pub const fn id(self) -> u16 {
        match self {
            SignInAlg::MlDsa44 => 0x0001,
            SignInAlg::MlDsa65 => 0x0002,
            SignInAlg::MlDsa87 => 0x0003,
        }
    }
    /// None for an id this implementation does not implement.
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }
    pub const fn public_key_len(self) -> usize {
        match self {
            SignInAlg::MlDsa44 => 1312,
            SignInAlg::MlDsa65 => 1952,
            SignInAlg::MlDsa87 => 2592,
        }
    }
    pub const fn signature_len(self) -> usize {
        match self {
            SignInAlg::MlDsa44 => 2420,
            SignInAlg::MlDsa65 => 3309,
            SignInAlg::MlDsa87 => 4627,
        }
    }

    /// FIPS 204 KeyGen from ξ, then Sign of `message` under [`SIGN_IN_CONTEXT`].
    /// Returns (public key, signature); the signing key is wiped.
    fn keygen_and_sign(
        self,
        xi: &[u8; KEY_GENERATION_RANDOMNESS_SIZE],
        message: impl FnOnce(&[u8]) -> Vec<u8>,
        rnd: [u8; SIGNING_RANDOMNESS_SIZE],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        macro_rules! run {
            ($m:ident) => {{
                let mut kp = $m::generate_key_pair(*xi);
                let pk = kp.verification_key.as_slice().to_vec();
                let signed = $m::sign(&kp.signing_key, &message(&pk), SIGN_IN_CONTEXT, rnd);
                kp.signing_key.as_mut_slice().zeroize();
                let sig = signed.map_err(|_| Error::Crypto)?.as_slice().to_vec();
                Ok((pk, sig))
            }};
        }
        match self {
            SignInAlg::MlDsa44 => run!(ml_dsa_44),
            SignInAlg::MlDsa65 => run!(ml_dsa_65),
            SignInAlg::MlDsa87 => run!(ml_dsa_87),
        }
    }

    /// FIPS 204 Verify of `message` under [`SIGN_IN_CONTEXT`]; false for a key
    /// or signature of the wrong length.
    pub fn verify(self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        fn run<const P: usize, const S: usize>(
            pk: &[u8],
            sig: &[u8],
            f: impl FnOnce(&MLDSAVerificationKey<P>, &MLDSASignature<S>) -> bool,
        ) -> bool {
            match (<[u8; P]>::try_from(pk), <[u8; S]>::try_from(sig)) {
                (Ok(pk), Ok(sig)) => f(&MLDSAVerificationKey::new(pk), &MLDSASignature::new(sig)),
                _ => false,
            }
        }
        let c = SIGN_IN_CONTEXT;
        match self {
            SignInAlg::MlDsa44 => run(public_key, signature, |k, s| ml_dsa_44::verify(k, message, c, s).is_ok()),
            SignInAlg::MlDsa65 => run(public_key, signature, |k, s| ml_dsa_65::verify(k, message, c, s).is_ok()),
            SignInAlg::MlDsa87 => run(public_key, signature, |k, s| ml_dsa_87::verify(k, message, c, s).is_ok()),
        }
    }
}

/// SignInRequest (0x44) (ACCESS §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInRequest {
    pub query_id: [u8; 16],
    pub origin: String,
    pub nonce: [u8; 32],
    pub issued_at: u64,
    pub expires: u64,
    /// Accepted algorithm ids, preferred first; ids this side does not
    /// implement are carried.
    pub algs: Vec<u16>,
}

impl SignInRequest {
    pub fn check(&self) -> Result<(), Error> {
        crate::offer::check_origin(&self.origin).map_err(|_| Error::Access("origin"))?;
        if !(ORIGIN_MIN..=ORIGIN_MAX).contains(&self.origin.len()) {
            return Err(Error::Access("origin length"));
        }
        if self.expires <= self.issued_at || self.expires - self.issued_at > SIGN_IN_MAX_VALIDITY {
            return Err(Error::Access("validity"));
        }
        if !(1..=SIGN_IN_MAX_ALGS).contains(&self.algs.len()) {
            return Err(Error::Access("algorithm count"));
        }
        if self.algs.iter().enumerate().any(|(i, a)| *a == 0 || self.algs[..i].contains(a)) {
            return Err(Error::Access("algorithm ids are nonzero and distinct"));
        }
        Ok(())
    }
    /// The first accepted algorithm this implementation has.
    pub fn chosen_alg(&self) -> Option<SignInAlg> {
        self.algs.iter().find_map(|id| SignInAlg::from_id(*id))
    }
    /// ACCESS §5.3: W refuses a statement that has expired at `now`.
    pub fn check_time(&self, now: u64) -> Result<(), Error> {
        if now > self.expires {
            return Err(Error::Expired);
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.bytes(&self.query_id).str16(&self.origin, ORIGIN_MIN, ORIGIN_MAX)?;
        w.bytes(&self.nonce).u64(self.issued_at).u64(self.expires).u16(self.algs.len() as u16);
        for a in &self.algs {
            w.u16(*a);
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        let origin = r.str16(ORIGIN_MIN, ORIGIN_MAX)?;
        let nonce = r.array()?;
        let issued_at = r.u64()?;
        let expires = r.u64()?;
        let n = r.u16()? as usize;
        if n > SIGN_IN_MAX_ALGS {
            return Err(Error::Access("algorithm count"));
        }
        let algs = (0..n).map(|_| r.u16()).collect::<Result<Vec<_>, _>>()?;
        r.finish()?;
        let req = SignInRequest { query_id, origin, nonce, issued_at, expires, algs };
        req.check()?;
        Ok(req)
    }

    /// The bytes signed under [`SIGN_IN_CONTEXT`] (ACCESS §5.3).
    pub fn statement(&self, alg: SignInAlg, public_key: &[u8]) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(alg.id());
        w.str16(&self.origin, ORIGIN_MIN, ORIGIN_MAX).expect("origin checked");
        w.bytes(&self.nonce).u64(self.issued_at).u64(self.expires).bytes(public_key);
        w.0
    }
}

/// The 32-byte seed ξ of `origin`'s sign-in key for `alg` (ACCESS §5.2).
pub fn sign_in_seed(seed: &[u8], account: u32, alg: SignInAlg, origin: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    if account >= 1 << 31 {
        return Err(Error::Access("account"));
    }
    let mut tag = Writer::default();
    tag.str16(origin, ORIGIN_MIN, ORIGIN_MAX)?;
    let path = [
        PathElement::new(ChildIndex::hardened(account), &[]),
        PathElement::new(ChildIndex::hardened(u32::from(alg.id())), &tag.0),
    ];
    let key = SecretKey::from_subpath(SIGN_IN_KEY_CONTEXT, seed, SIGN_IN_ZIP_NUMBER, &path)
        .map_err(|_| Error::Access("seed"))?;
    Ok(Zeroizing::new(*key.data()))
}

/// What a sign-in request came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInOutcome {
    Signed { alg: SignInAlg, public_key: Vec<u8>, signature: Vec<u8> },
    Declined,
    /// None of the request's algorithms is one the wallet implements.
    NoAcceptedAlgorithm,
}

/// Wallet, once the person approved: signs `req` with the key of its origin
/// for `account` (ACCESS §5.2, §5.3). `rnd` is FIPS 204's per-signature
/// randomness (hedged signing).
pub fn sign_in(
    seed: &[u8],
    account: u32,
    req: &SignInRequest,
    now: u64,
    rnd: [u8; SIGNING_RANDOMNESS_SIZE],
) -> Result<SignInOutcome, Error> {
    req.check()?;
    req.check_time(now)?;
    let Some(alg) = req.chosen_alg() else { return Ok(SignInOutcome::NoAcceptedAlgorithm) };
    let xi = sign_in_seed(seed, account, alg, &req.origin)?;
    let (public_key, signature) = alg.keygen_and_sign(&xi, |pk| req.statement(alg, pk), rnd)?;
    Ok(SignInOutcome::Signed { alg, public_key, signature })
}

/// SignInPart (0x45): one part of a sign-in answer (ACCESS §5, §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInPart {
    pub query_id: [u8; 16],
    /// 0 signed, 1 declined, 2 no accepted algorithm.
    pub status: u8,
    pub alg: u16,
    pub part: u8,
    pub parts: u8,
    pub bytes: Vec<u8>,
}

impl SignInPart {
    fn check(&self) -> Result<(), Error> {
        if self.parts == 0 || self.part >= self.parts || self.bytes.len() > SIGN_IN_PART_MAX {
            return Err(Error::Access("sign-in part"));
        }
        match self.status {
            0 if self.alg != 0 && !self.bytes.is_empty() => Ok(()),
            1 | 2 if self.alg == 0 && self.parts == 1 && self.bytes.is_empty() => Ok(()),
            _ => Err(Error::Access("sign-in part status")),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.bytes(&self.query_id).u8(self.status).u16(self.alg).u8(self.part).u8(self.parts);
        w.u16(self.bytes.len() as u16).bytes(&self.bytes);
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        let status = r.u8()?;
        let alg = r.u16()?;
        let part = r.u8()?;
        let parts = r.u8()?;
        let n = r.u16()? as usize;
        if n > SIGN_IN_PART_MAX {
            return Err(Error::Access("sign-in part"));
        }
        let bytes = r.take(n)?.to_vec();
        r.finish()?;
        let p = SignInPart { query_id, status, alg, part, parts, bytes };
        p.check()?;
        Ok(p)
    }
}

/// Splits an outcome into the parts W sends, in order (ACCESS §5.1).
pub fn sign_in_parts(query_id: [u8; 16], outcome: &SignInOutcome) -> Vec<SignInPart> {
    let single = |status| vec![SignInPart { query_id, status, alg: 0, part: 0, parts: 1, bytes: Vec::new() }];
    match outcome {
        SignInOutcome::Declined => single(1),
        SignInOutcome::NoAcceptedAlgorithm => single(2),
        SignInOutcome::Signed { alg, public_key, signature } => {
            let all: Vec<u8> = public_key.iter().chain(signature).copied().collect();
            let chunks: Vec<&[u8]> = all.chunks(SIGN_IN_PART_MAX).collect();
            let parts = u8::try_from(chunks.len()).expect("every registered algorithm fits 255 parts");
            chunks
                .into_iter()
                .enumerate()
                .map(|(i, c)| SignInPart { query_id, status: 0, alg: alg.id(), part: i as u8, parts, bytes: c.to_vec() })
                .collect()
        }
    }
}

/// App: collects the parts of one sign-in answer (ACCESS §5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignInAssembly {
    first: Option<(u8, u16, u8)>,
    parts: Vec<Option<Vec<u8>>>,
}

impl SignInAssembly {
    /// Adds a part. Returns the outcome once every part is in, checking the
    /// signature against `req`. Refuses a part that disagrees with the
    /// first in status, algorithm or count, one already received, and a
    /// set that does not make exactly one key and one valid signature.
    pub fn add(&mut self, req: &SignInRequest, p: SignInPart) -> Result<Option<SignInOutcome>, Error> {
        p.check()?;
        let head = (p.status, p.alg, p.parts);
        match self.first {
            None => {
                self.first = Some(head);
                self.parts = vec![None; p.parts as usize];
            }
            Some(h) if h != head => return Err(Error::Access("sign-in parts disagree")),
            Some(_) => {}
        }
        let slot = &mut self.parts[p.part as usize];
        if slot.is_some() {
            return Err(Error::Access("sign-in part repeated"));
        }
        *slot = Some(p.bytes);
        if self.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        let all: Vec<u8> = self.parts.iter().flatten().flatten().copied().collect();
        match head.0 {
            1 => Ok(Some(SignInOutcome::Declined)),
            2 => Ok(Some(SignInOutcome::NoAcceptedAlgorithm)),
            _ => {
                let alg = SignInAlg::from_id(head.1).ok_or(Error::Access("algorithm not implemented"))?;
                if !req.algs.contains(&head.1) {
                    return Err(Error::Access("algorithm not accepted"));
                }
                if all.len() != alg.public_key_len() + alg.signature_len() {
                    return Err(Error::Access("sign-in length"));
                }
                let (public_key, signature) = all.split_at(alg.public_key_len());
                if !alg.verify(public_key, &req.statement(alg, public_key), signature) {
                    return Err(Error::Access("sign-in signature"));
                }
                Ok(Some(SignInOutcome::Signed { alg, public_key: public_key.to_vec(), signature: signature.to_vec() }))
            }
        }
    }
}

/// HistoryQuery (0x46) (ACCESS §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryQuery {
    pub query_id: [u8; 16],
    /// 0 for the newest page; else a `next` from an earlier answer.
    pub cursor: u64,
}

impl HistoryQuery {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(&self.query_id).u64(self.cursor);
        w.0
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let q = HistoryQuery { query_id: r.array()?, cursor: r.u64()? };
        r.finish()?;
        Ok(q)
    }
}

/// Where a history entry stands (ACCESS §6; CONNECT §6.5 states 0..=2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryState {
    Mined,
    Waiting,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Explorer byte order.
    pub txid: [u8; 32],
    pub state: HistoryState,
    /// Block height; above 0 exactly when mined.
    pub height: u32,
    /// Unix seconds the wallet first saw the transaction.
    pub time: u64,
    pub in_zat: u64,
    pub out_zat: u64,
}

const HISTORY_ENTRY_LEN: usize = 32 + 1 + 4 + 8 + 8 + 8;
const _: () = assert!(16 + 1 + 8 + 8 + 2 + HISTORY_PAGE_MAX * HISTORY_ENTRY_LEN <= crate::messages::MAX_BODY);
const _: () = assert!(16 + 1 + 2 + 1 + 1 + 2 + SIGN_IN_PART_MAX <= crate::messages::MAX_BODY);

/// HistoryAnswer (0x47) (ACCESS §6, §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryAnswer {
    pub query_id: [u8; 16],
    /// False when the wallet could not read its history: no entries, and
    /// never read as an empty history.
    pub read: bool,
    pub since: u64,
    /// Cursor of the following page; 0 when there is none.
    pub next: u64,
    /// Newest first.
    pub entries: Vec<HistoryEntry>,
}

impl HistoryAnswer {
    pub fn check(&self) -> Result<(), Error> {
        if self.entries.len() > HISTORY_PAGE_MAX {
            return Err(Error::Access("history page"));
        }
        if !self.read && (!self.entries.is_empty() || self.next != 0) {
            return Err(Error::Access("unread history has no entries"));
        }
        for (i, e) in self.entries.iter().enumerate() {
            if e.txid == [0; 32] || self.entries[..i].iter().any(|p| p.txid == e.txid) {
                return Err(Error::Access("history txids are nonzero and distinct"));
            }
            if (e.state == HistoryState::Mined) != (e.height > 0) {
                return Err(Error::Access("height is set exactly when mined"));
            }
            if e.in_zat > MAX_MONEY_ZAT || e.out_zat > MAX_MONEY_ZAT {
                return Err(Error::Amount("history amount"));
            }
            if e.time < self.since || i > 0 && e.time > self.entries[i - 1].time {
                return Err(Error::Access("history entries are newest first, from since on"));
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.bytes(&self.query_id).u8(u8::from(!self.read)).u64(self.since).u64(self.next);
        w.u16(self.entries.len() as u16);
        for e in &self.entries {
            let state = match e.state {
                HistoryState::Mined => 0,
                HistoryState::Waiting => 1,
                HistoryState::Expired => 2,
            };
            w.bytes(&e.txid).u8(state).u32(e.height).u64(e.time).u64(e.in_zat).u64(e.out_zat);
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        let read = match r.u8()? {
            0 => true,
            1 => false,
            _ => return Err(Error::Access("history status")),
        };
        let since = r.u64()?;
        let next = r.u64()?;
        let n = r.u16()? as usize;
        if n > HISTORY_PAGE_MAX {
            return Err(Error::Access("history page"));
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let txid = r.array()?;
            let state = match r.u8()? {
                0 => HistoryState::Mined,
                1 => HistoryState::Waiting,
                2 => HistoryState::Expired,
                _ => return Err(Error::Access("history state")),
            };
            entries.push(HistoryEntry { txid, state, height: r.u32()?, time: r.u64()?, in_zat: r.u64()?, out_zat: r.u64()? });
        }
        r.finish()?;
        let a = HistoryAnswer { query_id, read, since, next, entries };
        a.check()?;
        Ok(a)
    }
}

/// CanPayQuery (0x48) (ACCESS §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanPayQuery {
    pub query_id: [u8; 16],
    pub zat: u64,
}

impl CanPayQuery {
    /// `zat` in 1..=`max_zat` of the session.
    pub fn check(&self, max_zat: u64) -> Result<(), Error> {
        if self.zat == 0 || self.zat > max_zat {
            return Err(Error::Amount("canPay amount"));
        }
        Ok(())
    }
    pub fn encode(&self, max_zat: u64) -> Result<Vec<u8>, Error> {
        self.check(max_zat)?;
        let mut w = Writer::default();
        w.bytes(&self.query_id).u64(self.zat);
        Ok(w.0)
    }
    pub fn decode(b: &[u8], max_zat: u64) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let q = CanPayQuery { query_id: r.array()?, zat: r.u64()? };
        r.finish()?;
        q.check(max_zat)?;
        Ok(q)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanPay {
    Yes,
    No,
    Unread,
    /// Past the rate limit of ACCESS §8.
    Limited,
}

/// CanPayAnswer (0x49) (ACCESS §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanPayAnswer {
    pub query_id: [u8; 16],
    pub answer: CanPay,
}

impl CanPayAnswer {
    pub fn encode(&self) -> Vec<u8> {
        let a = match self.answer {
            CanPay::Yes => 0,
            CanPay::No => 1,
            CanPay::Unread => 2,
            CanPay::Limited => 3,
        };
        let mut w = Writer::default();
        w.bytes(&self.query_id).u8(a);
        w.0
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        let answer = match r.u8()? {
            0 => CanPay::Yes,
            1 => CanPay::No,
            2 => CanPay::Unread,
            3 => CanPay::Limited,
            _ => return Err(Error::Access("canPay answer")),
        };
        r.finish()?;
        Ok(CanPayAnswer { query_id, answer })
    }
}

/// Wallet: the `zat` values answered yes or no, with when, for the rate limit
/// of ACCESS §8. Saved with the session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanPayLedger {
    /// (zat, unix seconds first answered in the current window), oldest first.
    pub(crate) answered: Vec<(u64, u64)>,
}

impl CanPayLedger {
    /// True when `zat` may be answered yes or no at `now`, recording it.
    /// A value already answered within the window costs nothing more.
    pub fn admit(&mut self, zat: u64, now: u64) -> bool {
        // An entry stamped after `now` (the clock stepped back) stays in force.
        self.answered.retain(|&(_, t)| now.saturating_sub(t) < CAN_PAY_WINDOW);
        if self.answered.iter().any(|&(z, _)| z == zat) {
            return true;
        }
        if self.answered.len() >= CAN_PAY_VALUES {
            return false;
        }
        self.answered.push((zat, now));
        true
    }

    /// Persistence: u8 count (0..=CAN_PAY_VALUES) + (zat u64, time u64) each.
    pub(crate) fn write(&self, w: &mut Writer) {
        w.u8(self.answered.len() as u8);
        for &(z, t) in &self.answered {
            w.u64(z).u64(t);
        }
    }
    pub(crate) fn read(r: &mut Reader) -> Result<Self, Error> {
        let n = r.u8()? as usize;
        if n > CAN_PAY_VALUES {
            return Err(Error::Malformed("canPay ledger"));
        }
        let answered = (0..n).map(|_| Ok((r.u64()?, r.u64()?))).collect::<Result<Vec<_>, Error>>()?;
        if answered.iter().enumerate().any(|(i, (z, _))| answered[..i].iter().any(|(p, _)| p == z)) {
            return Err(Error::Malformed("canPay ledger"));
        }
        Ok(CanPayLedger { answered })
    }
}

impl SignInAssembly {
    /// Persistence: flag u8 [+ status u8, alg u16, parts u8, then per part
    /// flag u8 [+ u16 length + bytes]].
    pub(crate) fn write(&self, w: &mut Writer) {
        let Some((status, alg, parts)) = self.first else {
            w.u8(0);
            return;
        };
        w.u8(1).u8(status).u16(alg).u8(parts);
        for p in &self.parts {
            match p {
                Some(b) => {
                    w.u8(1).u16(b.len() as u16).bytes(b);
                }
                None => {
                    w.u8(0);
                }
            }
        }
    }
    pub(crate) fn read(r: &mut Reader) -> Result<Self, Error> {
        let first = match r.u8()? {
            0 => return Ok(SignInAssembly::default()),
            1 => (r.u8()?, r.u16()?, r.u8()?),
            _ => return Err(Error::Malformed("flag")),
        };
        if first.2 == 0 {
            return Err(Error::Malformed("sign-in parts"));
        }
        let mut parts = Vec::with_capacity(first.2 as usize);
        for _ in 0..first.2 {
            parts.push(match r.u8()? {
                0 => None,
                1 => {
                    let n = r.u16()? as usize;
                    if n > SIGN_IN_PART_MAX {
                        return Err(Error::Malformed("sign-in part"));
                    }
                    Some(r.take(n)?.to_vec())
                }
                _ => return Err(Error::Malformed("flag")),
            });
        }
        if parts.iter().all(Option::is_none) || parts.iter().all(Option::is_some) {
            return Err(Error::Malformed("sign-in parts"));
        }
        Ok(SignInAssembly { first: Some(first), parts })
    }
}
