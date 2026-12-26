//! Hello, result and query bodies (docs/CONNECT.md §6.1, §6.3, §6.4, §6.5).

use crate::codec::{Reader, Writer};
use crate::Error;

pub const CAP_MULTI_RECIPIENT: u32 = 1 << 0;
pub const CAP_NU63: u32 = 1 << 1;
/// Answers RequestStatusQuery and TxStatusQuery (§6.4, §6.5).
pub const CAP_QUERIES: u32 = 1 << 2;
/// A `max_payments` field follows `caps` (§6.1). Set only with
/// `CAP_MULTI_RECIPIENT`.
pub const CAP_MAX_PAYMENTS: u32 = 1 << 3;
/// Takes SwapPaymentRequests (SWAP §2).
pub const CAP_SWAPS: u32 = 1 << 4;
/// Takes the return of §2.2: an AppHello may carry `return_link`.
pub const CAP_HANDOFF_RETURN: u32 = 1 << 5;
/// Takes the AccessRequests of ACCESS §2.
pub const CAP_ACCESS: u32 = 1 << 6;
/// Takes an AppHello with `max_zat` = 0, a view-only pairing (ACCESS §3).
pub const CAP_VIEW_ONLY: u32 = 1 << 7;
/// Confirms the pairing, takes an end time with each request and its
/// withdrawal, and answers a status query about one still waiting (§6.7).
/// Adds fields to four bodies. Set only with `CAP_QUERIES`.
pub const CAP_LIFECYCLE: u32 = 1 << 8;
const CAPS_KNOWN: u32 = CAP_MULTI_RECIPIENT
    | CAP_NU63
    | CAP_QUERIES
    | CAP_MAX_PAYMENTS
    | CAP_SWAPS
    | CAP_HANDOFF_RETURN
    | CAP_ACCESS
    | CAP_VIEW_ONLY
    | CAP_LIFECYCLE;

/// Bounds of `return_link` in bytes (§6.1).
pub const RETURN_LINK_MIN: usize = 11;
pub const RETURN_LINK_MAX: usize = 256;

/// 21 000 000 ZEC in zatoshi.
pub const MAX_MONEY_ZAT: u64 = 21_000_000 * 100_000_000;

/// The chain a wallet is on (§6.1). `Regtest` is a local development
/// chain; an app refuses it in release builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Main,
    Test,
    Regtest,
}

impl Network {
    fn to_u8(self) -> u8 {
        match self {
            Network::Main => 0,
            Network::Test => 1,
            Network::Regtest => 2,
        }
    }
    fn from_u8(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Network::Main),
            1 => Ok(Network::Test),
            2 => Ok(Network::Regtest),
            _ => Err(Error::Malformed("network")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletHello {
    pub wallet_name: String,
    pub network: Network,
    pub caps: u32,
    /// Most payments the wallet takes in one request, 2..=65535, carried
    /// exactly when `caps` has `CAP_MAX_PAYMENTS`; 0 otherwise, meaning no
    /// declared limit (§6.1).
    pub max_payments: u16,
}

impl WalletHello {
    pub fn multi_recipient(&self) -> bool {
        self.caps & CAP_MULTI_RECIPIENT != 0
    }
    pub fn nu63(&self) -> bool {
        self.caps & CAP_NU63 != 0
    }
    pub fn queries(&self) -> bool {
        self.caps & CAP_QUERIES != 0
    }
    pub fn swaps(&self) -> bool {
        self.caps & CAP_SWAPS != 0
    }
    pub fn handoff_return(&self) -> bool {
        self.caps & CAP_HANDOFF_RETURN != 0
    }
    pub fn access(&self) -> bool {
        self.caps & CAP_ACCESS != 0
    }
    pub fn view_only(&self) -> bool {
        self.caps & CAP_VIEW_ONLY != 0
    }
    pub fn lifecycle(&self) -> bool {
        self.caps & CAP_LIFECYCLE != 0
    }
    /// The declared limit on payments per request, or 0 for none.
    pub fn max_payments(&self) -> u16 {
        self.max_payments
    }
    fn check(&self) -> Result<(), Error> {
        if self.caps & !CAPS_KNOWN != 0 {
            return Err(Error::Malformed("caps"));
        }
        let declared = self.caps & CAP_MAX_PAYMENTS != 0;
        if declared != (self.max_payments != 0) {
            return Err(Error::Malformed("max_payments present exactly when its cap is set"));
        }
        if declared && (!self.multi_recipient() || self.max_payments < 2) {
            return Err(Error::Malformed("max_payments needs multiRecipient and a limit of at least 2"));
        }
        if self.lifecycle() && !self.queries() {
            return Err(Error::Malformed("lifecycle needs queries"));
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        crate::payment::check_shown_name(&self.wallet_name)?;
        self.encode_saved()
    }
    /// [`WalletHello::encode`] for a session's saved state, which keeps the
    /// name it was paired with.
    pub(crate) fn encode_saved(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.str16(&self.wallet_name, 1, 64)?;
        w.u8(self.network.to_u8()).u32(self.caps);
        if self.max_payments != 0 {
            w.u16(self.max_payments);
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let h = Self::decode_saved(b)?;
        crate::payment::check_shown_name(&h.wallet_name)?;
        Ok(h)
    }
    /// [`WalletHello::decode`] of what [`WalletHello::encode_saved`] wrote.
    pub(crate) fn decode_saved(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let wallet_name = r.str16(1, 64)?;
        let network = Network::from_u8(r.u8()?)?;
        let caps = r.u32()?;
        if caps & !CAPS_KNOWN != 0 {
            return Err(Error::Malformed("caps"));
        }
        let max_payments = if caps & CAP_MAX_PAYMENTS != 0 { r.u16()? } else { 0 };
        r.finish()?;
        let h = WalletHello { wallet_name, network, caps, max_payments };
        h.check()?;
        Ok(h)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppHello {
    pub app_name: String,
    pub max_zat: u64,
    /// The `link_prefix` W returns `ret_text` through (§2.2), or `None`.
    pub return_link: Option<String>,
}

impl AppHello {
    /// `max_zat` 0 is a view-only pairing (ACCESS §3), sent only to a
    /// wallet that declared `viewOnly`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        crate::payment::check_shown_name(&self.app_name)?;
        self.encode_saved()
    }
    /// [`AppHello::encode`] for a session's saved state, which keeps the name
    /// it was paired with.
    pub(crate) fn encode_saved(&self) -> Result<Vec<u8>, Error> {
        if self.max_zat > MAX_MONEY_ZAT {
            return Err(Error::Amount("max_zat"));
        }
        let mut w = Writer::default();
        w.str16(&self.app_name, 1, 64)?;
        w.u64(self.max_zat);
        if let Some(link) = &self.return_link {
            check_link_prefix(link)?;
            w.str16(link, RETURN_LINK_MIN, RETURN_LINK_MAX)?;
        }
        Ok(w.0)
    }
    /// `wallet_caps` are the receiving wallet's own: without bit 5 no byte
    /// may follow `max_zat` (§6.1); without `viewOnly` `max_zat` is at
    /// least 1 (ACCESS §3).
    pub fn decode(b: &[u8], wallet_caps: u32) -> Result<Self, Error> {
        let h = Self::decode_saved(b, wallet_caps)?;
        crate::payment::check_shown_name(&h.app_name)?;
        Ok(h)
    }
    /// [`AppHello::decode`] of what [`AppHello::encode_saved`] wrote.
    pub(crate) fn decode_saved(b: &[u8], wallet_caps: u32) -> Result<Self, Error> {
        let handoff_return = wallet_caps & CAP_HANDOFF_RETURN != 0;
        let mut r = Reader::new(b);
        let app_name = r.str16(1, 64)?;
        let max_zat = r.u64()?;
        let return_link = if handoff_return && !r.is_empty() {
            let link = r.str16(RETURN_LINK_MIN, RETURN_LINK_MAX)?;
            check_link_prefix(&link)?;
            Some(link)
        } else {
            None
        };
        r.finish()?;
        if (max_zat == 0 && wallet_caps & CAP_VIEW_ONLY == 0) || max_zat > MAX_MONEY_ZAT {
            return Err(Error::Amount("max_zat"));
        }
        Ok(AppHello { app_name, max_zat, return_link })
    }
}

/// `link_prefix` of §2.1: `"https://" host path`, host lower-case DNS
/// labels without port or userinfo, path one or more `/segment`; as a
/// `return_link` (§6.1) also the bounds `RETURN_LINK_MIN..=RETURN_LINK_MAX` bytes.
pub fn check_link_prefix(s: &str) -> Result<(), Error> {
    const BAD: Error = Error::Malformed("link_prefix");
    if !(RETURN_LINK_MIN..=RETURN_LINK_MAX).contains(&s.len()) {
        return Err(BAD);
    }
    let rest = s.strip_prefix("https://").ok_or(BAD)?;
    let slash = rest.find('/').ok_or(BAD)?;
    let (host, path) = rest.split_at(slash);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    if !host.split('.').all(label_ok) {
        return Err(BAD);
    }
    let seg_ok = |g: &str| {
        !g.is_empty() && g.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~'))
    };
    if !path[1..].split('/').all(seg_ok) {
        return Err(BAD);
    }
    Ok(())
}

/// What became of a request (§6.3). Only `Broadcast` is a payment; only
/// `Declined` and `NotBuilt` are safe to send again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultStatus {
    /// 0: handed to the network.
    Broadcast,
    /// 1: the person declined; no transaction was built.
    Declined,
    /// 2: refused before any transaction was built.
    NotBuilt,
    /// 3: a transaction was built and signed and is not known to have
    /// reached the network. It may still land.
    BuiltUnsent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentResult {
    pub request_id: [u8; 16],
    pub status: ResultStatus,
    /// Transaction id: non-zero for `Broadcast`; the built transaction's id,
    /// or all zero when the wallet does not know it, for `BuiltUnsent`; all
    /// zero for `Declined` and `NotBuilt`.
    pub txid: [u8; 32],
    pub reason: String,
}

impl ResultStatus {
    fn to_u8(self) -> u8 {
        match self {
            ResultStatus::Broadcast => 0,
            ResultStatus::Declined => 1,
            ResultStatus::NotBuilt => 2,
            ResultStatus::BuiltUnsent => 3,
        }
    }
    fn from_u8(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(ResultStatus::Broadcast),
            1 => Ok(ResultStatus::Declined),
            2 => Ok(ResultStatus::NotBuilt),
            3 => Ok(ResultStatus::BuiltUnsent),
            _ => Err(Error::Malformed("status")),
        }
    }
}

impl PaymentResult {
    fn check(&self) -> Result<(), Error> {
        let zero = self.txid == [0u8; 32];
        match self.status {
            ResultStatus::Broadcast if zero || !self.reason.is_empty() => {
                Err(Error::Malformed("broadcast result needs a txid and no reason"))
            }
            ResultStatus::Declined | ResultStatus::NotBuilt if !zero => {
                Err(Error::Malformed("txid on a result where nothing was built"))
            }
            _ => Ok(()),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.bytes(&self.request_id);
        w.u8(self.status.to_u8());
        w.bytes(&self.txid);
        crate::payment::check_shown_text(&self.reason)?;
        w.str16(&self.reason, 0, 200)?;
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let request_id = r.array()?;
        let status = ResultStatus::from_u8(r.u8()?)?;
        let txid = r.array()?;
        let reason = r.str16(0, 200)?;
        crate::payment::check_shown_text(&reason)?;
        r.finish()?;
        let res = PaymentResult { request_id, status, txid, reason };
        res.check()?;
        Ok(res)
    }
}

// ------------------------------------------------------------- queries

/// Most transaction ids in one TxStatusQuery (§6.5). An answer entry is
/// 32 + 1 + 4 + 8 = 45 bytes; a session body holds at most
/// 4096 - 16 (tag) - 2 (block length) - 1 (type) = 4077 bytes; an answer
/// is 16 + 2 + 45 n bytes, and 16 + 2 + 45 * 90 = 4068 fits where 91 (4113)
/// does not.
pub const MAX_QUERY_TXIDS: usize = 90;

/// Body bytes available to one session message (§5.2).
pub const MAX_BODY: usize = 4096 - 16 - 2 - 1;

const ZERO_TXID: [u8; 32] = [0; 32];

/// RequestStatusQuery (type 0x12, A → W): what became of `request_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestStatusQuery {
    pub query_id: [u8; 16],
    pub request_id: [u8; 16],
}

impl RequestStatusQuery {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(&self.query_id).bytes(&self.request_id);
        w.0
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let q = RequestStatusQuery { query_id: r.array()?, request_id: r.array()? };
        r.finish()?;
        Ok(q)
    }
}

/// What a wallet's own record says became of a request (§6.4). Values 0..=3
/// are the §6.3 statuses with the same meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// 0: handed to the network, not known to be mined or expired.
    Broadcast,
    /// 1: the person declined; nothing was built.
    Declined,
    /// 2: refused before any transaction was signed.
    NotBuilt,
    /// 3: signed, not known to have reached the network. May still land.
    BuiltUnsent,
    /// 4: mined at `height`.
    Mined,
    /// 5: expired unmined; it can no longer land.
    Expired,
    /// 6: no record of the request: never received, or forgotten. The
    /// wallet will never act on it (§6.4).
    Unknown,
    /// 7: received and not decided, nothing signed. Only from a wallet that
    /// declared `lifecycle` (§6.7).
    Waiting,
}

impl RequestState {
    fn to_u8(self) -> u8 {
        match self {
            RequestState::Broadcast => 0,
            RequestState::Declined => 1,
            RequestState::NotBuilt => 2,
            RequestState::BuiltUnsent => 3,
            RequestState::Mined => 4,
            RequestState::Expired => 5,
            RequestState::Unknown => 6,
            RequestState::Waiting => 7,
        }
    }
    fn from_u8(v: u8, lifecycle: bool) -> Result<Self, Error> {
        Ok(match v {
            0 => RequestState::Broadcast,
            1 => RequestState::Declined,
            2 => RequestState::NotBuilt,
            3 => RequestState::BuiltUnsent,
            4 => RequestState::Mined,
            5 => RequestState::Expired,
            6 => RequestState::Unknown,
            7 if lifecycle => RequestState::Waiting,
            _ => return Err(Error::Malformed("request state")),
        })
    }
}

/// What a wallet holds of the swap that carries a payment (SWAP §2):
/// the fields a SwapPaymentResult has, in the answer to a status query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapDetails {
    /// Not empty.
    pub provider: String,
    /// Not empty.
    pub deposit_address: String,
    /// Empty for none.
    pub deposit_memo: String,
    /// The provider's id for the swap; empty when the deposit address is it.
    pub reference: String,
    /// The amount of `asset` the quote delivers, a decimal in whole units;
    /// empty when unknown.
    pub quoted: String,
}

impl SwapDetails {
    fn check(&self) -> Result<(), Error> {
        check_ascii(&self.provider, 1, MAX_SWAP_PROVIDER_LEN, "provider")?;
        check_ascii(&self.deposit_address, 1, MAX_SWAP_FIELD_LEN, "deposit address")?;
        check_ascii(&self.deposit_memo, 0, MAX_SWAP_FIELD_LEN, "deposit memo")?;
        check_ascii(&self.reference, 0, MAX_SWAP_FIELD_LEN, "reference")?;
        check_asset_amount(&self.quoted, "quoted")
    }
    /// Five strings, all empty for None.
    fn write(details: Option<&Self>, w: &mut Writer) -> Result<(), Error> {
        let fields = match details {
            Some(d) => [&d.provider, &d.deposit_address, &d.deposit_memo, &d.reference, &d.quoted].map(String::as_str),
            None => [""; 5],
        };
        for (s, max) in fields.into_iter().zip(SWAP_DETAIL_MAX) {
            w.str16(s, 0, max)?;
        }
        Ok(())
    }
    fn read(r: &mut Reader) -> Result<Option<Self>, Error> {
        let [a, b, c, d, e] = SWAP_DETAIL_MAX;
        let d = SwapDetails {
            provider: r.str16(0, a)?,
            deposit_address: r.str16(0, b)?,
            deposit_memo: r.str16(0, c)?,
            reference: r.str16(0, d)?,
            quoted: r.str16(0, e)?,
        };
        let empty = [&d.provider, &d.deposit_address, &d.deposit_memo, &d.reference, &d.quoted].iter().all(|s| s.is_empty());
        Ok(if empty { None } else { Some(d) })
    }
}

/// RequestStatusAnswer (type 0x13, W → A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestStatusAnswer {
    pub query_id: [u8; 16],
    pub request_id: [u8; 16],
    pub state: RequestState,
    /// Explorer byte order (§6.3). Non-zero for Broadcast, Mined, Expired;
    /// the built transaction's id or all zero for BuiltUnsent; all zero for
    /// Declined, NotBuilt, Unknown, Waiting.
    pub txid: [u8; 32],
    /// Block height for Mined (above zero); zero otherwise.
    pub height: u32,
    /// The swap of a swap payment request in state Broadcast, BuiltUnsent,
    /// Mined or Expired. None when the wallet no longer holds it, in any
    /// other state, for a payment request, and from a wallet that did not
    /// declare `lifecycle` (SWAP §2).
    pub swap: Option<SwapDetails>,
}

impl RequestStatusAnswer {
    fn check(&self) -> Result<(), Error> {
        use RequestState as S;
        let zero = self.txid == ZERO_TXID;
        match self.state {
            S::Broadcast | S::Mined | S::Expired if zero => {
                return Err(Error::Malformed("request state needs a txid"));
            }
            S::Declined | S::NotBuilt | S::Unknown | S::Waiting if !zero => {
                return Err(Error::Malformed("txid on a request state where nothing was built"));
            }
            _ => {}
        }
        match (&self.swap, self.state) {
            (None, _) => {}
            (Some(d), S::Broadcast | S::BuiltUnsent | S::Mined | S::Expired) => d.check()?,
            (Some(_), _) => {
                return Err(Error::Malformed("swap details on a request state where nothing was built"));
            }
        }
        match (self.state, self.height) {
            (S::Mined, 0) => Err(Error::Malformed("mined needs a height")),
            (S::Mined, _) | (_, 0) => Ok(()),
            _ => Err(Error::Malformed("height on a state that is not mined")),
        }
    }
    /// `lifecycle` is whether the wallet declared it: the body then ends with
    /// the swap's fields, and without it neither they nor Waiting are sent.
    pub fn encode(&self, lifecycle: bool) -> Result<Vec<u8>, Error> {
        self.check()?;
        if !lifecycle && (self.swap.is_some() || self.state == RequestState::Waiting) {
            return Err(Error::LifecycleUnsupported);
        }
        let mut w = Writer::default();
        w.bytes(&self.query_id).bytes(&self.request_id).u8(self.state.to_u8()).bytes(&self.txid).u32(self.height);
        if lifecycle {
            SwapDetails::write(self.swap.as_ref(), &mut w)?;
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8], lifecycle: bool) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let a = RequestStatusAnswer {
            query_id: r.array()?,
            request_id: r.array()?,
            state: RequestState::from_u8(r.u8()?, lifecycle)?,
            txid: r.array()?,
            height: r.u32()?,
            swap: if lifecycle { SwapDetails::read(&mut r)? } else { None },
        };
        r.finish()?;
        a.check()?;
        Ok(a)
    }
}

fn check_txids(txids: &[[u8; 32]]) -> Result<(), Error> {
    if txids.is_empty() || txids.len() > MAX_QUERY_TXIDS {
        return Err(Error::Malformed("txid count"));
    }
    for (i, t) in txids.iter().enumerate() {
        if *t == ZERO_TXID {
            return Err(Error::Malformed("all-zero txid"));
        }
        if txids[..i].contains(t) {
            return Err(Error::Malformed("duplicate txid"));
        }
    }
    Ok(())
}

/// TxStatusQuery (type 0x14, A → W): 1..=90 distinct, non-zero txids in
/// explorer byte order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStatusQuery {
    pub query_id: [u8; 16],
    pub txids: Vec<[u8; 32]>,
}

impl TxStatusQuery {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        check_txids(&self.txids)?;
        let mut w = Writer::default();
        w.bytes(&self.query_id).u16(self.txids.len() as u16);
        for t in &self.txids {
            w.bytes(t);
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        let n = r.u16()? as usize;
        if n == 0 || n > MAX_QUERY_TXIDS {
            return Err(Error::Malformed("txid count"));
        }
        let txids = (0..n).map(|_| r.array()).collect::<Result<Vec<_>, _>>()?;
        r.finish()?;
        check_txids(&txids)?;
        Ok(TxStatusQuery { query_id, txids })
    }
}

/// Where a transaction stands in the wallet's history (§6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    /// 0: mined at `height`.
    Mined,
    /// 1: in the mempool, or still being sent.
    Waiting,
    /// 2: expired unmined.
    Expired,
    /// 3: the wallet read its history and holds no such transaction.
    Absent,
    /// 4: the wallet could not read its history. Never the same as Absent.
    Unread,
}

impl TxState {
    fn to_u8(self) -> u8 {
        match self {
            TxState::Mined => 0,
            TxState::Waiting => 1,
            TxState::Expired => 2,
            TxState::Absent => 3,
            TxState::Unread => 4,
        }
    }
    fn from_u8(v: u8) -> Result<Self, Error> {
        Ok(match v {
            0 => TxState::Mined,
            1 => TxState::Waiting,
            2 => TxState::Expired,
            3 => TxState::Absent,
            4 => TxState::Unread,
            _ => return Err(Error::Malformed("tx state")),
        })
    }
}

/// One transaction's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStatus {
    pub txid: [u8; 32],
    pub state: TxState,
    /// Block height for Mined (above zero); zero otherwise.
    pub height: u32,
    /// Zatoshi this transaction added to the wallet's account: its balance
    /// change when above zero, else zero. Zero for Absent and Unread.
    pub received_zat: u64,
}

impl TxStatus {
    fn check(&self) -> Result<(), Error> {
        match (self.state, self.height) {
            (TxState::Mined, 0) => return Err(Error::Malformed("mined needs a height")),
            (TxState::Mined, _) | (_, 0) => {}
            _ => return Err(Error::Malformed("height on a state that is not mined")),
        }
        if self.received_zat > MAX_MONEY_ZAT {
            return Err(Error::Amount("received above 21M ZEC"));
        }
        if matches!(self.state, TxState::Absent | TxState::Unread) && self.received_zat != 0 {
            return Err(Error::Malformed("received on a transaction the wallet does not hold"));
        }
        Ok(())
    }
}

/// TxStatusAnswer (type 0x15, W → A): one entry per queried txid, in the
/// query's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStatusAnswer {
    pub query_id: [u8; 16],
    pub entries: Vec<TxStatus>,
}

impl TxStatusAnswer {
    fn check(&self) -> Result<(), Error> {
        let txids: Vec<[u8; 32]> = self.entries.iter().map(|e| e.txid).collect();
        check_txids(&txids)?;
        self.entries.iter().try_for_each(TxStatus::check)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let mut w = Writer::default();
        w.bytes(&self.query_id).u16(self.entries.len() as u16);
        for e in &self.entries {
            w.bytes(&e.txid).u8(e.state.to_u8()).u32(e.height).u64(e.received_zat);
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let query_id = r.array()?;
        let n = r.u16()? as usize;
        if n == 0 || n > MAX_QUERY_TXIDS {
            return Err(Error::Malformed("txid count"));
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push(TxStatus {
                txid: r.array()?,
                state: TxState::from_u8(r.u8()?)?,
                height: r.u32()?,
                received_zat: r.u64()?,
            });
        }
        r.finish()?;
        let a = TxStatusAnswer { query_id, entries };
        a.check()?;
        Ok(a)
    }
}

// ------------------------------------------------------------- swaps

/// SWAP §2 rule 3: `asset` is a CAIP-19 asset type, at most
/// 8 + 1 + 32 + 1 + 8 + 1 + 128 = 179 bytes; `recipient` a CAIP-10
/// account_address of 1..=128.
pub const MAX_SWAP_ASSET_LEN: usize = 179;
pub const MAX_SWAP_RECIPIENT_LEN: usize = 128;
/// SWAP §2 result: `provider` 0..=64 bytes; `deposit_address`, `deposit_memo`
/// and `reference` 0..=128.
pub const MAX_SWAP_PROVIDER_LEN: usize = 64;
pub const MAX_SWAP_FIELD_LEN: usize = 128;
/// `owed` and `quoted` (SWAP §2): 0..=40 bytes.
pub const MAX_ASSET_AMOUNT_LEN: usize = 40;
/// Longest `provider`, `deposit_address`, `deposit_memo`, `reference`, `quoted`.
const SWAP_DETAIL_MAX: [usize; 5] =
    [MAX_SWAP_PROVIDER_LEN, MAX_SWAP_FIELD_LEN, MAX_SWAP_FIELD_LEN, MAX_SWAP_FIELD_LEN, MAX_ASSET_AMOUNT_LEN];

/// Printable ASCII, `0x21..=0x7E`, of `min..=max` bytes (SWAP §2, Result).
fn check_ascii(s: &str, min: usize, max: usize, what: &'static str) -> Result<(), Error> {
    if s.len() < min || s.len() > max || !s.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::Swap(what));
    }
    Ok(())
}

/// An amount in whole units of an asset, or empty (SWAP §2 `owed`, `quoted`):
/// digits with no leading zero before another digit, then optionally `.` and
/// digits; not zero.
fn check_asset_amount(s: &str, what: &'static str) -> Result<(), Error> {
    if s.is_empty() {
        return Ok(());
    }
    let digits = |d: &str| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit());
    let (whole, part) = s.split_once('.').map_or((s, None), |(w, p)| (w, Some(p)));
    let canonical = digits(whole) && (whole.len() == 1 || !whole.starts_with('0')) && part.is_none_or(digits);
    if s.len() > MAX_ASSET_AMOUNT_LEN || !canonical || !s.bytes().any(|b| (b'1'..=b'9').contains(&b)) {
        return Err(Error::Swap(what));
    }
    Ok(())
}

/// A CAIP-2 namespace or CAIP-19 asset namespace: 3..=8 of `[-a-z0-9]`.
fn caip_namespace(s: &str) -> bool {
    (3..=8).contains(&s.len()) && s.bytes().all(|b| b == b'-' || b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A CAIP-2 reference: 1..=32 of `[-_a-zA-Z0-9]`.
fn caip_chain_reference(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b == b'-' || b == b'_' || b.is_ascii_alphanumeric())
}

/// A CAIP-19 asset reference or CAIP-10 account_address: 1..=128 of
/// `[-.%a-zA-Z0-9]`, each `%` followed by two upper-case hexadecimal digits
/// that stand for a byte outside `[-.a-zA-Z0-9]`, and the decoded bytes
/// UTF-8 (SWAP §2 rule 3).
fn caip_reference(s: &str) -> bool {
    let b = s.as_bytes();
    if !(1..=128).contains(&b.len()) {
        return false;
    }
    let plain = |c: u8| c == b'-' || c == b'.' || c.is_ascii_alphanumeric();
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut decoded = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) else { return false };
                let byte = h << 4 | l;
                if plain(byte) {
                    return false;
                }
                decoded.push(byte);
                i += 3;
            }
            c if plain(c) => {
                decoded.push(c);
                i += 1;
            }
            _ => return false,
        }
    }
    std::str::from_utf8(&decoded).is_ok()
}

/// A CAIP-19 asset type without an asset ID:
/// `namespace:reference/asset_namespace:asset_reference` (SWAP §2 rule 3).
pub fn is_caip19_asset_type(s: &str) -> bool {
    let Some((chain, asset)) = s.split_once('/') else { return false };
    let (Some((ns, r)), Some((ans, ar))) = (chain.split_once(':'), asset.split_once(':')) else {
        return false;
    };
    caip_namespace(ns) && caip_chain_reference(r) && caip_namespace(ans) && caip_reference(ar)
}

/// SwapPaymentRequest (type 0x16, A → W): send exactly `zat` through a
/// swap that pays `recipient` in `asset`, a CAIP-19 asset type whose chain
/// is where it is delivered (SWAP §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapPaymentRequest {
    pub request_id: [u8; 16],
    pub zat: u64,
    /// CAIP-19 asset type, e.g. `eip155:8453/erc20:0x833589fc…`.
    pub asset: String,
    /// CAIP-10 account_address on the asset's chain.
    pub recipient: String,
    /// Who is paid, held to §6.2 rule 8; empty for none.
    pub label: String,
    /// Unix seconds after which the wallet does not begin to sign it (§6.7);
    /// 0 for none, exactly when the wallet did not declare `lifecycle`.
    pub expires: u64,
    /// The amount of `asset` the debt comes to, the app's figure: a decimal
    /// in whole units, 1..=40 bytes, or empty for none. Always empty to a
    /// wallet that did not declare `lifecycle`.
    pub owed: String,
}

/// What `expires` must be (§6.7): above 0 to a wallet that declared
/// `lifecycle`, 0 (absent on the wire) to one that did not.
pub(crate) fn check_expires(expires: u64, lifecycle: bool) -> Result<(), Error> {
    match (lifecycle, expires) {
        (true, 0) => Err(Error::Malformed("expires")),
        (false, 1..) => Err(Error::LifecycleUnsupported),
        _ => Ok(()),
    }
}

/// The `expires` that ends a request body, when `lifecycle` says it has one;
/// 0 otherwise. A 0 on the wire is refused.
pub(crate) fn read_expires(r: &mut Reader, lifecycle: bool) -> Result<u64, Error> {
    let expires = if lifecycle { r.u64()? } else { 0 };
    check_expires(expires, lifecycle)?;
    Ok(expires)
}

impl SwapPaymentRequest {
    /// SWAP §2 rules 2-4. `max_zat` is the AppHello's.
    pub fn check(&self, max_zat: u64) -> Result<(), Error> {
        if self.zat == 0 || self.zat > max_zat || self.zat > MAX_MONEY_ZAT {
            return Err(Error::Amount("swap zat"));
        }
        if !is_caip19_asset_type(&self.asset) {
            return Err(Error::Swap("asset"));
        }
        if !caip_reference(&self.recipient) {
            return Err(Error::Swap("recipient"));
        }
        if !self.label.is_empty() {
            crate::payment::check_label(&self.label)?;
        }
        check_asset_amount(&self.owed, "owed")
    }
    /// `lifecycle` is whether the wallet declared it: `expires`, above 0, and
    /// `owed` are written exactly then.
    pub fn encode(&self, max_zat: u64, lifecycle: bool) -> Result<Vec<u8>, Error> {
        self.check(max_zat)?;
        check_expires(self.expires, lifecycle)?;
        if !lifecycle && !self.owed.is_empty() {
            return Err(Error::LifecycleUnsupported);
        }
        let mut w = Writer::default();
        w.bytes(&self.request_id).u64(self.zat);
        w.str16(&self.asset, 1, MAX_SWAP_ASSET_LEN)?;
        w.str16(&self.recipient, 1, MAX_SWAP_RECIPIENT_LEN)?;
        w.str16(&self.label, 0, crate::payment::MAX_LABEL_LEN)?;
        if lifecycle {
            w.u64(self.expires).str16(&self.owed, 0, MAX_ASSET_AMOUNT_LEN)?;
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8], max_zat: u64, lifecycle: bool) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let req = SwapPaymentRequest {
            request_id: r.array()?,
            zat: r.u64()?,
            asset: r.str16(1, MAX_SWAP_ASSET_LEN)?,
            recipient: r.str16(1, MAX_SWAP_RECIPIENT_LEN)?,
            label: r.str16(0, crate::payment::MAX_LABEL_LEN)?,
            expires: read_expires(&mut r, lifecycle)?,
            owed: if lifecycle { r.str16(0, MAX_ASSET_AMOUNT_LEN)? } else { String::new() },
        };
        r.finish()?;
        req.check(max_zat)?;
        Ok(req)
    }
}

/// SwapPaymentResult (type 0x17, W → A): what became of a swap payment
/// request (SWAP §2). `status` and `txid` are held to §6.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapPaymentResult {
    pub request_id: [u8; 16],
    pub status: ResultStatus,
    /// The deposit transaction, explorer byte order (§6.3).
    pub txid: [u8; 32],
    /// Status 0 and 3: not empty. Status 1 and 2: empty.
    pub provider: String,
    pub deposit_address: String,
    /// Empty for none, and for status 1 and 2.
    pub deposit_memo: String,
    /// The provider's id for the swap; empty when the deposit address is it.
    pub reference: String,
    pub reason: String,
    /// The amount of `asset` the quote delivers to the recipient, a decimal
    /// in whole units; empty when unknown, for status 1 and 2, and from a
    /// wallet that did not declare `lifecycle`.
    pub quoted: String,
}

impl SwapPaymentResult {
    fn check(&self) -> Result<(), Error> {
        PaymentResult {
            request_id: self.request_id,
            status: self.status,
            txid: self.txid,
            reason: self.reason.clone(),
        }
        .check()?;
        let built = matches!(self.status, ResultStatus::Broadcast | ResultStatus::BuiltUnsent);
        if built {
            SwapDetails {
                provider: self.provider.clone(),
                deposit_address: self.deposit_address.clone(),
                deposit_memo: self.deposit_memo.clone(),
                reference: self.reference.clone(),
                quoted: self.quoted.clone(),
            }
            .check()?;
        } else if !(self.provider.is_empty()
            && self.deposit_address.is_empty()
            && self.deposit_memo.is_empty()
            && self.reference.is_empty()
            && self.quoted.is_empty())
        {
            return Err(Error::Malformed("swap details on a result where nothing was built"));
        }
        Ok(())
    }
    /// `lifecycle` is whether the wallet declared it: `quoted` is written, and
    /// may be other than empty, exactly then.
    pub fn encode(&self, lifecycle: bool) -> Result<Vec<u8>, Error> {
        self.check()?;
        if !lifecycle && !self.quoted.is_empty() {
            return Err(Error::LifecycleUnsupported);
        }
        let mut w = Writer::default();
        w.bytes(&self.request_id).u8(self.status.to_u8()).bytes(&self.txid);
        w.str16(&self.provider, 0, MAX_SWAP_PROVIDER_LEN)?;
        w.str16(&self.deposit_address, 0, MAX_SWAP_FIELD_LEN)?;
        w.str16(&self.deposit_memo, 0, MAX_SWAP_FIELD_LEN)?;
        w.str16(&self.reference, 0, MAX_SWAP_FIELD_LEN)?;
        crate::payment::check_shown_text(&self.reason)?;
        w.str16(&self.reason, 0, 200)?;
        if lifecycle {
            w.str16(&self.quoted, 0, MAX_ASSET_AMOUNT_LEN)?;
        }
        Ok(w.0)
    }
    pub fn decode(b: &[u8], lifecycle: bool) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        let res = SwapPaymentResult {
            request_id: r.array()?,
            status: ResultStatus::from_u8(r.u8()?)?,
            txid: r.array()?,
            provider: r.str16(0, MAX_SWAP_PROVIDER_LEN)?,
            deposit_address: r.str16(0, MAX_SWAP_FIELD_LEN)?,
            deposit_memo: r.str16(0, MAX_SWAP_FIELD_LEN)?,
            reference: r.str16(0, MAX_SWAP_FIELD_LEN)?,
            reason: r.str16(0, 200)?,
            quoted: if lifecycle { r.str16(0, MAX_ASSET_AMOUNT_LEN)? } else { String::new() },
        };
        r.finish()?;
        crate::payment::check_shown_text(&res.reason)?;
        res.check()?;
        Ok(res)
    }
}
