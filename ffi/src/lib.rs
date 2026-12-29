//! zeconnect (docs/CONNECT.md) as a Swift, Kotlin or Dart host reaches it.
//!
//! Task-level only: pairing, session, payment request and result, and the
//! status queries. No primitive crosses. Randomness is the operating system's; the clock is the
//! host's, passed as Unix seconds. Nothing calls back into the host.
//!
//! Mailbox ids cross as 16-byte lists and frames as byte lists. Every method
//! that changes a `Session` changes its secrets; the host persists
//! `Session::to_bytes` after each such call, in Keychain/Keystore-protected
//! storage only, and sends a frame the call sealed only once that save has
//! completed (docs/CONNECT.md §3): a frame sent before it would, after a
//! crash, be sealed again under the same message key, nonce and id.

use std::sync::{Arc, Mutex, MutexGuard};

use zeconnect as core;
use zeconnect::crypto::{Entropy, OsEntropy};

uniffi::setup_scaffolding!();

// ------------------------------------------------------------------ errors

/// A refusal. `detail` names the rule; hosts branch on the variant.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum ConnectError {
    Malformed { detail: String },
    Crypto,
    BadKey,
    CommitMismatch,
    Expired,
    TooLarge,
    Amount { detail: String },
    State { detail: String },
    Revoked,
    NotShielded,
    WrongNetwork,
    MultiRecipientUnsupported,
    UnknownRequest,
    WrongDirection,
    OrchardNeedsNu63,
    Label { detail: String },
    QueriesUnsupported,
    UnknownQuery,
    /// More payments in one request than the wallet's `max_payments`.
    TooManyPayments { max: u16 },
    /// A swap request to a wallet that did not declare `swaps` (SWAP §2).
    SwapsUnsupported,
    /// A swap request or result field breaks SWAP §2.
    Swap { detail: String },
    /// An access module rule refused it (ACCESS §2-§8), or the session is
    /// view-only (ACCESS §3).
    Access { detail: String },
    /// An access message to or from a wallet that did not declare `access`,
    /// or a view-only pairing with one that did not declare `viewOnly`.
    AccessUnsupported,
    /// A payment's memo is not text the wallet can show (§6.2 rule 6).
    Memo { detail: String },
    /// A field or message of §6.7 to or from a wallet that did not declare
    /// `lifecycle`.
    LifecycleUnsupported,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ConnectError {}

impl From<core::Error> for ConnectError {
    fn from(e: core::Error) -> Self {
        use core::Error as E;
        match e {
            E::Malformed(d) => ConnectError::Malformed { detail: d.to_owned() },
            E::Crypto => ConnectError::Crypto,
            E::BadKey => ConnectError::BadKey,
            E::CommitMismatch => ConnectError::CommitMismatch,
            E::Expired => ConnectError::Expired,
            E::TooLarge => ConnectError::TooLarge,
            E::Amount(d) => ConnectError::Amount { detail: d.to_owned() },
            E::State(d) => ConnectError::State { detail: d.to_owned() },
            E::Revoked => ConnectError::Revoked,
            E::NotShielded => ConnectError::NotShielded,
            E::WrongNetwork => ConnectError::WrongNetwork,
            E::MultiRecipientUnsupported => ConnectError::MultiRecipientUnsupported,
            E::UnknownRequest => ConnectError::UnknownRequest,
            E::WrongDirection => ConnectError::WrongDirection,
            E::OrchardNeedsNu63 => ConnectError::OrchardNeedsNu63,
            E::Label(d) => ConnectError::Label { detail: d.to_owned() },
            E::QueriesUnsupported => ConnectError::QueriesUnsupported,
            E::UnknownQuery => ConnectError::UnknownQuery,
            E::TooManyPayments { max } => ConnectError::TooManyPayments { max },
            E::SwapsUnsupported => ConnectError::SwapsUnsupported,
            E::Swap(d) => ConnectError::Swap { detail: d.to_owned() },
            E::Access(d) => ConnectError::Access { detail: d.to_owned() },
            E::AccessUnsupported => ConnectError::AccessUnsupported,
            E::Memo(d) => ConnectError::Memo { detail: d.to_owned() },
            E::LifecycleUnsupported => ConnectError::LifecycleUnsupported,
        }
    }
}

type Result<T> = std::result::Result<T, ConnectError>;

fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N]> {
    b.try_into()
        .map_err(|_| ConnectError::Malformed { detail: format!("{what} must be {N} bytes") })
}

/// A lock whose holder panicked may have left half-updated key state; the
/// object is refused from then on rather than used.
fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    m.lock().map_err(|_| ConnectError::State { detail: "object unusable after a panic".into() })
}

// ----------------------------------------------------------------- records

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Network {
    Main,
    Test,
    /// A local development chain (§6.1). An app refuses it in release builds.
    Regtest,
}

impl From<Network> for core::messages::Network {
    fn from(n: Network) -> Self {
        match n {
            Network::Main => Self::Main,
            Network::Test => Self::Test,
            Network::Regtest => Self::Regtest,
        }
    }
}

impl From<core::messages::Network> for Network {
    fn from(n: core::messages::Network) -> Self {
        match n {
            core::messages::Network::Main => Self::Main,
            core::messages::Network::Test => Self::Test,
            core::messages::Network::Regtest => Self::Regtest,
        }
    }
}

/// What a wallet declares at pairing (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WalletHello {
    pub wallet_name: String,
    pub network: Network,
    /// Pays several recipients in one transaction (`multiRecipient`).
    pub multi_recipient: bool,
    /// Pays Orchard receivers into Ironwood (NU6.3, ZIP 326).
    pub nu63: bool,
    /// Answers request and transaction status queries (`queries`, §6.4).
    pub queries: bool,
    /// Most payments the wallet takes in one request (`maxPayments`, §6.1):
    /// 2..=65535 with `multi_recipient`, or 0 for no declared limit. A
    /// wallet whose signer caps one transaction declares that cap here.
    pub max_payments: u16,
    /// Takes swap payment requests (`swaps`, SWAP §2): makes a payment due
    /// in another asset through a swap provider of its own choosing.
    pub swaps: bool,
    /// Takes the return of a same-device pairing without a code
    /// (`handoffReturn`, §2.2).
    pub handoff_return: bool,
    /// Takes AccessRequests (`access`, ACCESS §1). Defaults to false, so a
    /// wallet written before ACCESS declares the same hello.
    #[uniffi(default = false)]
    pub access: bool,
    /// Pairs an app that asks for no payments, `max_zat` 0 (`viewOnly`,
    /// ACCESS §3).
    #[uniffi(default = false)]
    pub view_only: bool,
    /// Confirms the pairing with `Session.confirm_pairing`, takes an end time
    /// with each request and its withdrawal, and answers a status query about
    /// one still waiting (`lifecycle`, §6.7). Needs `queries`.
    #[uniffi(default = false)]
    pub lifecycle: bool,
}

impl From<WalletHello> for core::messages::WalletHello {
    fn from(h: WalletHello) -> Self {
        use core::messages::{
            CAP_ACCESS, CAP_HANDOFF_RETURN, CAP_MAX_PAYMENTS, CAP_MULTI_RECIPIENT, CAP_NU63, CAP_QUERIES, CAP_SWAPS,
            CAP_VIEW_ONLY, CAP_LIFECYCLE,
        };
        let mut caps = 0;
        if h.multi_recipient {
            caps |= CAP_MULTI_RECIPIENT;
        }
        if h.nu63 {
            caps |= CAP_NU63;
        }
        if h.queries {
            caps |= CAP_QUERIES;
        }
        if h.max_payments != 0 {
            caps |= CAP_MAX_PAYMENTS;
        }
        if h.swaps {
            caps |= CAP_SWAPS;
        }
        if h.handoff_return {
            caps |= CAP_HANDOFF_RETURN;
        }
        if h.access {
            caps |= CAP_ACCESS;
        }
        if h.view_only {
            caps |= CAP_VIEW_ONLY;
        }
        if h.lifecycle {
            caps |= CAP_LIFECYCLE;
        }
        Self { wallet_name: h.wallet_name, network: h.network.into(), caps, max_payments: h.max_payments }
    }
}

impl From<&core::messages::WalletHello> for WalletHello {
    fn from(h: &core::messages::WalletHello) -> Self {
        Self {
            wallet_name: h.wallet_name.clone(),
            network: h.network.into(),
            multi_recipient: h.multi_recipient(),
            nu63: h.nu63(),
            queries: h.queries(),
            max_payments: h.max_payments(),
            swaps: h.swaps(),
            handoff_return: h.handoff_return(),
            access: h.access(),
            view_only: h.view_only(),
            lifecycle: h.lifecycle(),
        }
    }
}

/// What the app declares at pairing (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AppHello {
    pub app_name: String,
    /// Largest total one request may ask for, in zatoshi; 0 for a
    /// view-only pairing (ACCESS §3), to a wallet that declared `viewOnly`.
    pub max_zat: u64,
    /// The app's own link the wallet returns through in a same-device
    /// pairing without a code (§2.2); `None` in every other pairing.
    pub return_link: Option<String>,
}

impl From<AppHello> for core::messages::AppHello {
    fn from(h: AppHello) -> Self {
        Self { app_name: h.app_name, max_zat: h.max_zat, return_link: h.return_link }
    }
}

impl From<&core::messages::AppHello> for AppHello {
    fn from(h: &core::messages::AppHello) -> Self {
        Self { app_name: h.app_name.clone(), max_zat: h.max_zat, return_link: h.return_link.clone() }
    }
}

/// A frame to PUT at mailbox `id` (16 bytes).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Outgoing {
    pub id: Vec<u8>,
    pub frame: Vec<u8>,
}

impl From<core::Outgoing> for Outgoing {
    fn from(o: core::Outgoing) -> Self {
        Self { id: o.id.to_vec(), frame: o.frame }
    }
}

/// One payee as the app asks for it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PaymentSpec {
    pub address: String,
    pub amount_zat: u64,
    /// Who is paid, for the wallet's approval screen (ZIP 321 `label`):
    /// 1..=96 bytes of UTF-8, no control or bidi-override character.
    pub label: Option<String>,
    /// Allows a transparent `address`, whose payment is public on the chain.
    /// Without it such an address is refused as `NotShielded` (§6.2 rule 1).
    #[uniffi(default = false)]
    pub transparent: bool,
}

impl From<PaymentSpec> for core::payment::PaymentSpec {
    fn from(p: PaymentSpec) -> Self {
        Self { address: p.address, amount_zat: p.amount_zat, label: p.label, transparent: p.transparent }
    }
}

/// A payee that passed every §6.2 rule. The approval screen shows all of it
/// (rule 13). `label` is the app's claim, not checked against the address.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CheckedPayment {
    pub address: String,
    pub amount_zat: u64,
    pub label: Option<String>,
    /// The text the payee receives with the payment, up to 512 bytes; it may
    /// hold line feeds. `None` for no memo. A wallet that sends it has shown it.
    pub memo: Option<String>,
    /// The app's text for the payer, sent to nobody. `None` for none.
    pub message: Option<String>,
    /// The address is transparent: the approval screen says that the address
    /// and the amount are public on the chain (rule 13).
    #[uniffi(default = false)]
    pub transparent: bool,
}

impl From<core::payment::CheckedPayment> for CheckedPayment {
    fn from(p: core::payment::CheckedPayment) -> Self {
        let core::payment::CheckedPayment { address, amount_zat, label, memo, message, transparent } = p;
        Self { address, amount_zat, label, memo, message, transparent }
    }
}

/// An address that passed §6.2 rules 1, 2 and 7, in its canonical encoding.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CheckedPayee {
    pub address: String,
    /// The address is transparent, so a payment to it is public on the chain.
    pub transparent: bool,
}

/// What a wallet's record says became of a request (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RequestState {
    /// Handed to the network; not known to be mined or expired.
    Broadcast,
    /// The person declined; nothing was built.
    Declined,
    /// Refused before any transaction was signed.
    NotBuilt,
    /// Signed, not known to have reached the network. May still land.
    BuiltUnsent,
    /// Mined at `height`.
    Mined,
    /// Expired unmined.
    Expired,
    /// No record: never received or forgotten. The wallet will never act on it.
    Unknown,
    /// Received and not decided, nothing signed. Only from a wallet that
    /// declared `lifecycle`, for a request still pending (§6.7).
    Waiting,
}

/// The swap that carries a payment, as its SwapPaymentResult has it (SWAP
/// §2). `provider` and `deposit_address` are not empty. `quoted` is the
/// amount of the asset the quote delivers, a decimal in whole units, or
/// empty when unknown.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SwapDetails {
    pub provider: String,
    pub deposit_address: String,
    pub deposit_memo: String,
    pub reference: String,
    pub quoted: String,
}

impl From<SwapDetails> for core::messages::SwapDetails {
    fn from(d: SwapDetails) -> Self {
        let SwapDetails { provider, deposit_address, deposit_memo, reference, quoted } = d;
        Self { provider, deposit_address, deposit_memo, reference, quoted }
    }
}

impl From<core::messages::SwapDetails> for SwapDetails {
    fn from(d: core::messages::SwapDetails) -> Self {
        let core::messages::SwapDetails { provider, deposit_address, deposit_memo, reference, quoted } = d;
        Self { provider, deposit_address, deposit_memo, reference, quoted }
    }
}

/// A wallet's answer to a RequestStatusQuery (§6.4). `query_id` and
/// `request_id` are 16 bytes, `txid` 32 bytes in explorer byte order:
/// non-zero for Broadcast, Mined, Expired; the built id or all zero for
/// BuiltUnsent; all zero otherwise. `height` is above zero only for Mined.
/// `swap` is given by a wallet that declared `lifecycle`, for a swap payment
/// request in state Broadcast, BuiltUnsent, Mined or Expired whose details
/// it still holds, so a lost SwapPaymentResult is recovered (SWAP §2).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RequestStatusAnswer {
    pub query_id: Vec<u8>,
    pub request_id: Vec<u8>,
    pub state: RequestState,
    pub txid: Vec<u8>,
    pub height: u32,
    #[uniffi(default = None)]
    pub swap: Option<SwapDetails>,
}

/// Where a transaction stands in the wallet's history (§6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TxState {
    Mined,
    /// In the mempool or still being sent.
    Waiting,
    /// Expired unmined.
    Expired,
    /// The history was read and holds no such transaction.
    Absent,
    /// The history could not be read. Never treat as Absent.
    Unread,
}

/// One transaction in a TxStatusAnswer. `received_zat` is what it added to
/// the wallet's account (zero when nothing, and for Absent and Unread).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TxStatus {
    pub txid: Vec<u8>,
    pub state: TxState,
    pub height: u32,
    pub received_zat: u64,
}

/// A wallet's answer to a TxStatusQuery (§6.5): one entry per queried txid,
/// in the query's order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TxStatusAnswer {
    pub query_id: Vec<u8>,
    pub entries: Vec<TxStatus>,
}

/// A query sealed for the wallet.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QuerySent {
    pub query_id: Vec<u8>,
    pub outgoing: Outgoing,
}

/// Transaction ids for `query_tx_status`, 32 bytes each, explorer byte order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TxIds {
    pub txids: Vec<Vec<u8>>,
}

/// The request code of a request (§6.2.1): four characters from
/// `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, the same on the app's and the
/// wallet's screen for one request of one session.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RequestCode {
    pub code: String,
}

/// A request id (16 bytes) for `query_request_status` and `request_code`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RequestId {
    pub request_id: Vec<u8>,
}

fn request_state_in(s: RequestState) -> core::messages::RequestState {
    use core::messages::RequestState as S;
    match s {
        RequestState::Broadcast => S::Broadcast,
        RequestState::Declined => S::Declined,
        RequestState::NotBuilt => S::NotBuilt,
        RequestState::BuiltUnsent => S::BuiltUnsent,
        RequestState::Mined => S::Mined,
        RequestState::Expired => S::Expired,
        RequestState::Unknown => S::Unknown,
        RequestState::Waiting => S::Waiting,
    }
}

fn request_state_out(s: core::messages::RequestState) -> RequestState {
    use core::messages::RequestState as S;
    match s {
        S::Broadcast => RequestState::Broadcast,
        S::Declined => RequestState::Declined,
        S::NotBuilt => RequestState::NotBuilt,
        S::BuiltUnsent => RequestState::BuiltUnsent,
        S::Mined => RequestState::Mined,
        S::Expired => RequestState::Expired,
        S::Unknown => RequestState::Unknown,
        S::Waiting => RequestState::Waiting,
    }
}

fn tx_state_in(s: TxState) -> core::messages::TxState {
    use core::messages::TxState as S;
    match s {
        TxState::Mined => S::Mined,
        TxState::Waiting => S::Waiting,
        TxState::Expired => S::Expired,
        TxState::Absent => S::Absent,
        TxState::Unread => S::Unread,
    }
}

fn tx_state_out(s: core::messages::TxState) -> TxState {
    use core::messages::TxState as S;
    match s {
        S::Mined => TxState::Mined,
        S::Waiting => TxState::Waiting,
        S::Expired => TxState::Expired,
        S::Absent => TxState::Absent,
        S::Unread => TxState::Unread,
    }
}

impl TryFrom<RequestStatusAnswer> for core::messages::RequestStatusAnswer {
    type Error = ConnectError;
    fn try_from(a: RequestStatusAnswer) -> Result<Self> {
        Ok(Self {
            query_id: fixed(&a.query_id, "query id")?,
            request_id: fixed(&a.request_id, "request id")?,
            state: request_state_in(a.state),
            txid: fixed(&a.txid, "txid")?,
            height: a.height,
            swap: a.swap.map(Into::into),
        })
    }
}

impl From<core::messages::RequestStatusAnswer> for RequestStatusAnswer {
    fn from(a: core::messages::RequestStatusAnswer) -> Self {
        Self {
            query_id: a.query_id.to_vec(),
            request_id: a.request_id.to_vec(),
            state: request_state_out(a.state),
            txid: a.txid.to_vec(),
            height: a.height,
            swap: a.swap.map(Into::into),
        }
    }
}

impl TryFrom<TxStatusAnswer> for core::messages::TxStatusAnswer {
    type Error = ConnectError;
    fn try_from(a: TxStatusAnswer) -> Result<Self> {
        let entries = a
            .entries
            .into_iter()
            .map(|e| {
                Ok(core::messages::TxStatus {
                    txid: fixed(&e.txid, "txid")?,
                    state: tx_state_in(e.state),
                    height: e.height,
                    received_zat: e.received_zat,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { query_id: fixed(&a.query_id, "query id")?, entries })
    }
}

impl From<core::messages::TxStatusAnswer> for TxStatusAnswer {
    fn from(a: core::messages::TxStatusAnswer) -> Self {
        Self {
            query_id: a.query_id.to_vec(),
            entries: a
                .entries
                .into_iter()
                .map(|e| TxStatus {
                    txid: e.txid.to_vec(),
                    state: tx_state_out(e.state),
                    height: e.height,
                    received_zat: e.received_zat,
                })
                .collect(),
        }
    }
}

/// What became of a request (§6.3). Only `Broadcast` is a payment; only
/// `Declined` and `NotBuilt` may be asked again. A wallet that cannot tell
/// whether a signed transaction reached the network answers `BuiltUnsent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ResultStatus {
    /// Handed to the network.
    Broadcast,
    /// The person declined; nothing was built.
    Declined,
    /// Refused before any transaction was built.
    NotBuilt,
    /// Built and signed, not known to have reached the network. May still land.
    BuiltUnsent,
}

/// A wallet's answer to one request (§6.3). `txid` is 32 bytes: non-zero
/// for `Broadcast`; for `BuiltUnsent` the built transaction's id, or all zero
/// when unknown; all zero for `Declined` and `NotBuilt`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PaymentResult {
    pub request_id: Vec<u8>,
    pub status: ResultStatus,
    pub txid: Vec<u8>,
    pub reason: String,
}

impl TryFrom<PaymentResult> for core::messages::PaymentResult {
    type Error = ConnectError;
    fn try_from(r: PaymentResult) -> Result<Self> {
        use core::messages::ResultStatus as S;
        Ok(Self {
            request_id: fixed(&r.request_id, "request id")?,
            status: match r.status {
                ResultStatus::Broadcast => S::Broadcast,
                ResultStatus::Declined => S::Declined,
                ResultStatus::NotBuilt => S::NotBuilt,
                ResultStatus::BuiltUnsent => S::BuiltUnsent,
            },
            txid: fixed(&r.txid, "txid")?,
            reason: r.reason,
        })
    }
}

impl From<core::messages::PaymentResult> for PaymentResult {
    fn from(r: core::messages::PaymentResult) -> Self {
        use core::messages::ResultStatus as S;
        Self {
            request_id: r.request_id.to_vec(),
            status: match r.status {
                S::Broadcast => ResultStatus::Broadcast,
                S::Declined => ResultStatus::Declined,
                S::NotBuilt => ResultStatus::NotBuilt,
                S::BuiltUnsent => ResultStatus::BuiltUnsent,
            },
            txid: r.txid.to_vec(),
            reason: r.reason,
        }
    }
}

fn status_to_core(s: ResultStatus) -> core::messages::ResultStatus {
    use core::messages::ResultStatus as S;
    match s {
        ResultStatus::Broadcast => S::Broadcast,
        ResultStatus::Declined => S::Declined,
        ResultStatus::NotBuilt => S::NotBuilt,
        ResultStatus::BuiltUnsent => S::BuiltUnsent,
    }
}

fn status_from_core(s: core::messages::ResultStatus) -> ResultStatus {
    use core::messages::ResultStatus as S;
    match s {
        S::Broadcast => ResultStatus::Broadcast,
        S::Declined => ResultStatus::Declined,
        S::NotBuilt => ResultStatus::NotBuilt,
        S::BuiltUnsent => ResultStatus::BuiltUnsent,
    }
}

/// A payment made by a swap (SWAP §2): exactly `zat` sent to the provider's
/// deposit, paying `recipient` in `asset`. `asset` is a CAIP-19 asset type,
/// whose CAIP-2 chain is where it is delivered, e.g.
/// `eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913`;
/// `recipient` is a CAIP-10 account_address on that chain. In both, a byte
/// outside `[-.a-zA-Z0-9]` is written `%` and two upper-case hex digits
/// (`_` as `%5F`), and no other byte is. `label` is who is paid, or empty.
/// `expires` is as [`Session::request_payment`]'s. `owed` is the amount of
/// `asset` the debt comes to, the app's figure: a decimal in whole units, at
/// most 40 bytes, not zero, or empty for none; always empty to a wallet that
/// did not declare `lifecycle`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SwapPaymentSpec {
    pub zat: u64,
    pub asset: String,
    pub recipient: String,
    pub label: String,
    pub expires: u64,
    #[uniffi(default = "")]
    pub owed: String,
}

impl From<SwapPaymentSpec> for core::messages::SwapPaymentRequest {
    fn from(s: SwapPaymentSpec) -> Self {
        Self {
            request_id: [0; 16],
            zat: s.zat,
            asset: s.asset,
            recipient: s.recipient,
            label: s.label,
            expires: s.expires,
            owed: s.owed,
        }
    }
}

/// A wallet's answer to one swap payment request (SWAP §2). `status` and
/// `txid` (the deposit's) as in [`PaymentResult`]. For `Broadcast` and
/// `BuiltUnsent`, `provider` and `deposit_address` are not empty; for
/// `Declined` and `NotBuilt`, every swap field is empty. `quoted` is the
/// amount of the asset the quote delivers to the recipient, a decimal in
/// whole units; empty when unknown, and always from a wallet that did not
/// declare `lifecycle`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SwapPaymentResult {
    pub request_id: Vec<u8>,
    pub status: ResultStatus,
    pub txid: Vec<u8>,
    pub provider: String,
    pub deposit_address: String,
    pub deposit_memo: String,
    pub reference: String,
    pub reason: String,
    #[uniffi(default = "")]
    pub quoted: String,
}

impl TryFrom<SwapPaymentResult> for core::messages::SwapPaymentResult {
    type Error = ConnectError;
    fn try_from(r: SwapPaymentResult) -> Result<Self> {
        Ok(Self {
            request_id: fixed(&r.request_id, "request id")?,
            status: status_to_core(r.status),
            txid: fixed(&r.txid, "txid")?,
            provider: r.provider,
            deposit_address: r.deposit_address,
            deposit_memo: r.deposit_memo,
            reference: r.reference,
            reason: r.reason,
            quoted: r.quoted,
        })
    }
}

impl From<core::messages::SwapPaymentResult> for SwapPaymentResult {
    fn from(r: core::messages::SwapPaymentResult) -> Self {
        Self {
            request_id: r.request_id.to_vec(),
            status: status_from_core(r.status),
            txid: r.txid.to_vec(),
            provider: r.provider,
            deposit_address: r.deposit_address,
            deposit_memo: r.deposit_memo,
            reference: r.reference,
            reason: r.reason,
            quoted: r.quoted,
        }
    }
}

// ----------------------------------------------------------- access modules
//
// Module sets are `u32` bit sets of the registry (ACCESS §2.1): bit 0
// address, 1 signIn, 2 appHistory, 4 fullHistory. A bit this
// library does not know is carried in a request and never granted.

/// The modules a session now holds (ACCESS §2). `withdrawal` when the
/// wallet narrowed them on its own (ACCESS §2.3).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccessGrant {
    pub request_id: Vec<u8>,
    pub withdrawal: bool,
    pub supported: u32,
    pub granted: u32,
    /// `fullHistory`'s start, unix seconds, when granted; else 0.
    pub since: u64,
}

impl From<core::access::AccessGrant> for AccessGrant {
    fn from(g: core::access::AccessGrant) -> Self {
        Self {
            request_id: g.request_id.to_vec(),
            withdrawal: g.is_withdrawal(),
            supported: g.supported.bits(),
            granted: g.granted.bits(),
            since: g.since,
        }
    }
}

/// Wallet: the answer to an AccessRequest, or with `request_id` None a
/// withdrawal. `granted` is the whole set the session holds from now.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccessDecision {
    pub request_id: Option<Vec<u8>>,
    pub supported: u32,
    pub granted: u32,
    pub since: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AddressAnswer {
    pub query_id: Vec<u8>,
    pub address: String,
}

/// A sign-in to `origin` (ACCESS §5): `nonce` from the verifier, the
/// statement valid `issued_at..=expires` (unix seconds, at most 24 h),
/// `algs` the accepted algorithm ids, preferred first (§5.1: 1 ML-DSA-44,
/// 2 ML-DSA-65, 3 ML-DSA-87).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignInRequest {
    pub query_id: Vec<u8>,
    pub origin: String,
    pub nonce: Vec<u8>,
    pub issued_at: u64,
    pub expires: u64,
    pub algs: Vec<u16>,
}

impl From<core::access::SignInRequest> for SignInRequest {
    fn from(r: core::access::SignInRequest) -> Self {
        Self {
            query_id: r.query_id.to_vec(),
            origin: r.origin,
            nonce: r.nonce.to_vec(),
            issued_at: r.issued_at,
            expires: r.expires,
            algs: r.algs,
        }
    }
}

/// Wallet: the person's decision on a sign-in. With `approved`, signs with
/// the key derived from `seed` for `account` and the request's origin
/// (ACCESS §5.2). The seed is wiped after use.
#[derive(uniffi::Record)]
pub struct SignInDecision {
    pub query_id: Vec<u8>,
    pub approved: bool,
    pub seed: Vec<u8>,
    pub account: u32,
    pub now: u64,
}

impl std::fmt::Debug for SignInDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignInDecision").field("approved", &self.approved).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SignInOutcome {
    /// `signature` over the statement of ACCESS §5.3, verified.
    Signed { alg: u16, public_key: Vec<u8>, signature: Vec<u8> },
    Declined,
    NoAcceptedAlgorithm,
}

impl From<core::access::SignInOutcome> for SignInOutcome {
    fn from(o: core::access::SignInOutcome) -> Self {
        use core::access::SignInOutcome as O;
        match o {
            O::Signed { alg, public_key, signature } => Self::Signed { alg: alg.id(), public_key, signature },
            O::Declined => Self::Declined,
            O::NoAcceptedAlgorithm => Self::NoAcceptedAlgorithm,
        }
    }
}

/// Frames to PUT, in order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Frames {
    pub frames: Vec<Outgoing>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HistoryState {
    Mined,
    Waiting,
    Expired,
}

/// One transaction of the account (ACCESS §6): `height` set exactly when
/// mined, `time` unix seconds, amounts in zatoshi.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryEntry {
    pub txid: Vec<u8>,
    pub state: HistoryState,
    pub height: u32,
    pub time: u64,
    pub in_zat: u64,
    pub out_zat: u64,
}

/// A page of history, newest first; `next` the cursor of the next page or
/// 0 for the last; `read` false while the wallet cannot read it yet.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryAnswer {
    pub query_id: Vec<u8>,
    pub read: bool,
    pub since: u64,
    pub next: u64,
    pub entries: Vec<HistoryEntry>,
}

impl TryFrom<HistoryAnswer> for core::access::HistoryAnswer {
    type Error = ConnectError;
    fn try_from(a: HistoryAnswer) -> Result<Self> {
        use core::access::HistoryState as S;
        let entries = a
            .entries
            .into_iter()
            .map(|e| {
                Ok(core::access::HistoryEntry {
                    txid: fixed(&e.txid, "txid")?,
                    state: match e.state {
                        HistoryState::Mined => S::Mined,
                        HistoryState::Waiting => S::Waiting,
                        HistoryState::Expired => S::Expired,
                    },
                    height: e.height,
                    time: e.time,
                    in_zat: e.in_zat,
                    out_zat: e.out_zat,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self { query_id: fixed(&a.query_id, "query id")?, read: a.read, since: a.since, next: a.next, entries })
    }
}

impl From<core::access::HistoryAnswer> for HistoryAnswer {
    fn from(a: core::access::HistoryAnswer) -> Self {
        use core::access::HistoryState as S;
        Self {
            query_id: a.query_id.to_vec(),
            read: a.read,
            since: a.since,
            next: a.next,
            entries: a
                .entries
                .into_iter()
                .map(|e| HistoryEntry {
                    txid: e.txid.to_vec(),
                    state: match e.state {
                        S::Mined => HistoryState::Mined,
                        S::Waiting => HistoryState::Waiting,
                        S::Expired => HistoryState::Expired,
                    },
                    height: e.height,
                    time: e.time,
                    in_zat: e.in_zat,
                    out_zat: e.out_zat,
                })
                .collect(),
        }
    }
}

/// What a received frame meant.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Event {
    /// Wallet side: a request that passed every §6.2 rule. `expires` is unix
    /// seconds, 0 exactly when this wallet did not declare `lifecycle`. A
    /// request already past it is reported too: once the wallet's clock is
    /// past `expires` it neither offers the request nor begins to sign it,
    /// and answers `NotBuilt` (§6.7).
    PaymentRequest { request_id: Vec<u8>, uri: String, payments: Vec<CheckedPayment>, expires: u64 },
    /// App side: the outcome of a request this session sent.
    PaymentResult { result: PaymentResult },
    /// Wallet side: a swap payment request that passed every SWAP §2 rule.
    /// Answer with `send_swap_result`. `payment.expires` is held to as a
    /// PaymentRequest's.
    SwapPaymentRequest { request_id: Vec<u8>, payment: SwapPaymentSpec },
    /// App side: the outcome of a swap payment request this session sent.
    SwapPaymentResult { result: SwapPaymentResult },
    /// Wallet side: the app takes back a request received without a result,
    /// a swap payment request when `swap` (§6.7). It stays pending: take it
    /// off the approval screen, sign nothing for it and answer `NotBuilt`
    /// with `send_result` or `send_swap_result`. When signing had begun, the
    /// withdrawal changes nothing. May arrive more than once.
    RequestWithdrawn { request_id: Vec<u8>, swap: bool },
    /// App side: the person confirmed the pairing on the wallet (§6.7).
    /// Reported when no other frame opened before; any frame shows as much, so
    /// `SessionInfo.wallet_confirmed` decides whether a payment request may
    /// be sent.
    PairingConfirmed,
    /// Wallet side: the app asks what became of `request_id` (§6.4).
    /// Answer with `answer_request_status`.
    RequestStatusQuery { query_id: Vec<u8>, request_id: Vec<u8> },
    /// Wallet side: the app asks about `txids` (§6.5). Answer with
    /// `answer_tx_status`, one entry per txid in this order.
    TxStatusQuery { query_id: Vec<u8>, txids: Vec<Vec<u8>> },
    /// App side: the answer to a RequestStatusQuery this session sent.
    RequestStatus { answer: RequestStatusAnswer },
    /// App side: the answer to a TxStatusQuery this session sent.
    TxStatus { answer: TxStatusAnswer },
    /// Wallet side: the app asks for `modules` (ACCESS §2), bits of the
    /// module registry, unknown bits included. Show each supported module
    /// and answer with `grant_access`.
    AccessRequest { request_id: Vec<u8>, modules: u32 },
    /// App side: the modules the session now holds (ACCESS §2, §2.3).
    AccessGrant { grant: AccessGrant },
    /// Wallet side: answer with `answer_address` (ACCESS §4).
    AddressQuery { query_id: Vec<u8> },
    /// App side: the session's address.
    Address { answer: AddressAnswer },
    /// Wallet side: answer with `answer_sign_in` (ACCESS §5).
    SignInRequest { request: SignInRequest },
    /// App side: part of a sign-in answer arrived; the rest are to come.
    SignInPending { query_id: Vec<u8> },
    /// App side: a sign-in answer; a signed one is already verified.
    SignIn { query_id: Vec<u8>, outcome: SignInOutcome },
    /// Wallet side: answer with `answer_history` (ACCESS §6, §7); `full`
    /// when `fullHistory` is granted.
    HistoryQuery { query_id: Vec<u8>, cursor: u64, full: bool },
    /// App side: a page of history.
    History { answer: HistoryAnswer },
    Revoked,
    /// The peer revoked, and frames it sent before may be unread, a payment's
    /// result among them (§5.4). The
    /// session is unchanged and the Revoke unread. Fetch every id in
    /// `current` and `stored` of `poll_ids(65)`, `receive` each frame and act
    /// on the results and answers, and fetch again after a round in which a
    /// frame other than the Revoke opened; then call `accept_revoke`. Every
    /// send is refused from here on, answers to queries included; drop a
    /// request found there unshown. Reading the Revoke again returns this
    /// event again, or `Revoked` once nothing is behind it: leave its id out.
    RevokeBehind,
    /// At `epoch` after a rekey; `reply`, when present, must be sent. A
    /// reply with the epoch unchanged is a copy of an accept already sent,
    /// for an offer the peer sent again (§5.3).
    Rekeyed { epoch: u32, reply: Option<Outgoing> },
    /// A rekey offer dropped by the tie rule or after `RevokeBehind`, a
    /// withdrawal of a request that is answered or was never received, a
    /// PairingConfirmed after another frame opened, or a `Waiting` for a request that has a
    /// result (§6.7).
    Ignored,
}

impl From<core::session::Event> for Event {
    fn from(e: core::session::Event) -> Self {
        use core::session::Event as E;
        match e {
            E::PaymentRequest { request_id, uri, payments, expires } => Event::PaymentRequest {
                request_id: request_id.to_vec(),
                uri,
                payments: payments.into_iter().map(Into::into).collect(),
                expires,
            },
            E::PaymentResult(r) => Event::PaymentResult { result: r.into() },
            E::SwapPaymentRequest(r) => Event::SwapPaymentRequest {
                request_id: r.request_id.to_vec(),
                payment: SwapPaymentSpec {
                    zat: r.zat,
                    asset: r.asset,
                    recipient: r.recipient,
                    label: r.label,
                    expires: r.expires,
                    owed: r.owed,
                },
            },
            E::SwapPaymentResult(r) => Event::SwapPaymentResult { result: r.into() },
            E::RequestWithdrawn { request_id, swap } => {
                Event::RequestWithdrawn { request_id: request_id.to_vec(), swap }
            }
            E::RequestStatusQuery(q) => {
                Event::RequestStatusQuery { query_id: q.query_id.to_vec(), request_id: q.request_id.to_vec() }
            }
            E::TxStatusQuery(q) => Event::TxStatusQuery {
                query_id: q.query_id.to_vec(),
                txids: q.txids.iter().map(|t| t.to_vec()).collect(),
            },
            E::RequestStatus(a) => Event::RequestStatus { answer: a.into() },
            E::TxStatus(a) => Event::TxStatus { answer: a.into() },
            E::AccessRequest(r) => Event::AccessRequest { request_id: r.request_id.to_vec(), modules: r.modules.bits() },
            E::AccessGrant(g) => Event::AccessGrant { grant: g.into() },
            E::AddressQuery(q) => Event::AddressQuery { query_id: q.query_id.to_vec() },
            E::Address(a) => Event::Address { answer: AddressAnswer { query_id: a.query_id.to_vec(), address: a.address } },
            E::SignInRequest(r) => Event::SignInRequest { request: r.into() },
            E::SignInPending { query_id } => Event::SignInPending { query_id: query_id.to_vec() },
            E::SignIn { query_id, outcome } => Event::SignIn { query_id: query_id.to_vec(), outcome: outcome.into() },
            E::HistoryQuery { query, full } => {
                Event::HistoryQuery { query_id: query.query_id.to_vec(), cursor: query.cursor, full }
            }
            E::History(a) => Event::History { answer: a.into() },
            E::Revoked => Event::Revoked,
            E::RevokeBehind => Event::RevokeBehind,
            E::PairingConfirmed => Event::PairingConfirmed,
            E::Rekeyed { epoch, reply } => Event::Rekeyed { epoch, reply: reply.map(Into::into) },
            E::Ignored => Event::Ignored,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Role {
    App,
    Wallet,
}

/// App side: a pairing that completed on message 1. The session is
/// `AppPairing::session()`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AppPaired {
    pub wallet: WalletHello,
    /// Shown on both screens; the person confirms they match. Not shown
    /// when `handoff` is set.
    pub confirmation_code: String,
    /// A pairing of §2.2: show no code, confirm only through
    /// `confirm_handoff_link` or `confirm_handoff_extra`.
    pub handoff: bool,
    /// Message 2, to PUT.
    pub msg2: Outgoing,
}

/// Wallet side: a pairing that completed on message 2. The session is
/// `WalletPairing::session()`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WalletPaired {
    pub app: AppHello,
    /// Not shown when `handoff` is set.
    pub confirmation_code: String,
    /// A pairing of §2.2: ask the person to approve `app.return_link`'s
    /// app, then `approve_handoff`.
    pub handoff: bool,
}

/// What a wallet returns to the app after the person approves (§2.2).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HandoffReturn {
    /// iOS: open this as a Universal Link only.
    pub link: String,
    /// Android: the extra `zeconnect.extra.RETURN` of the explicit intent.
    pub ret_text: String,
}

// Bytes cross only inside records, in both directions: uniffi-bindgen-dart
// 0.1.3 passes a top-level byte-list argument without the i32 length prefix
// uniffi's `Lift for Vec<T>` reads, and generates no success path for a
// method returning `Result` of a String, byte list or list of byte lists.
// It cannot decode an object inside a record, so a completed pairing hands
// out its session from `session()`.

/// A frame fetched from mailbox `id` (16 bytes).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Fetched {
    pub id: Vec<u8>,
    pub frame: Vec<u8>,
}

/// Refuses a frame fetched from any mailbox but `want`.
fn from_mailbox(f: &Fetched, want: [u8; 16]) -> Result<()> {
    let id: [u8; 16] = fixed(&f.id, "mailbox id")?;
    if id != want {
        return Err(ConnectError::Malformed { detail: "frame from another mailbox id".into() });
    }
    Ok(())
}

/// What the app shows and polls while an offer is open.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct OfferInfo {
    /// The `zeconnect1:` text the QR code carries.
    pub text: String,
    pub expiry: u64,
    /// Mailbox id to poll for message 1.
    pub msg1_id: Vec<u8>,
}

impl std::fmt::Debug for OfferInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfferInfo").field("expiry", &self.expiry).field("msg1_id", &self.msg1_id).finish_non_exhaustive()
    }
}

/// Where both sides reach the mailbox (CONNECT §2, §3.1): the directory
/// base URL, the Oblivious HTTP relay for its gateway, and the 32-byte hash
/// of the gateway's key configuration.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MailboxRoute {
    pub relay: String,
    pub ohttp_relay: String,
    pub keys_hash: Vec<u8>,
}

impl TryFrom<MailboxRoute> for core::offer::Route {
    type Error = ConnectError;
    fn try_from(r: MailboxRoute) -> Result<Self> {
        Ok(core::offer::Route { relay: r.relay, ohttp_relay: r.ohttp_relay, keys_hash: fixed(&r.keys_hash, "keys_hash")? })
    }
}

impl From<core::offer::Route> for MailboxRoute {
    fn from(r: core::offer::Route) -> Self {
        MailboxRoute { relay: r.relay, ohttp_relay: r.ohttp_relay, keys_hash: r.keys_hash.to_vec() }
    }
}

/// The link that wakes the app in a pairing of §2.2, `None` when there is
/// none to open (`WalletPairing::wake_link`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WakeLink {
    pub link: Option<String>,
}

/// What a scanned offer says, and the ids the wallet uses.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScannedOffer {
    /// Display name from the offer; not authenticated.
    pub app_name: String,
    pub route: MailboxRoute,
    /// Unix seconds; the handshake is refused after it (§2).
    pub expiry: u64,
    pub msg0_id: Vec<u8>,
    pub msg2_id: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SessionInfo {
    pub role: Role,
    pub epoch: u32,
    pub revoked: bool,
    pub wallet: WalletHello,
    pub app: AppHello,
    /// Requests without a result: sent (app) or received (wallet).
    pub pending_requests: Vec<Vec<u8>>,
    /// Query ids without an answer, oldest first: sent (app) or received
    /// (wallet). At most 16; the oldest is forgotten when another opens.
    pub pending_queries: Vec<Vec<u8>>,
    /// No payment request of any kind crosses this session (ACCESS §3).
    pub view_only: bool,
    /// Modules the session holds, and every module the wallet implements
    /// as of its latest grant (ACCESS §2).
    pub granted: u32,
    pub supported: u32,
    /// `fullHistory`'s start while granted, else 0.
    pub full_history_since: u64,
    /// App: a frame from the wallet has opened in this session, which shows
    /// that the person confirmed the pairing there (§6.7). Read from the
    /// saved session. Always false for a wallet, and once revoked.
    pub wallet_confirmed: bool,
}

/// Mailbox ids to fetch. `ids` holds all of them; the other three hold the
/// same ids by how often each is worth a read (§5.2).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PollIds {
    /// Of the current epoch, then of the previous one while it is kept: ids
    /// of stored keys, then the next `window`.
    pub ids: Vec<Vec<u8>>,
    /// The next `window` ids (at most 65) of the current epoch, in the order
    /// the peer uses them.
    pub current: Vec<Vec<u8>>,
    /// The same of the previous epoch, empty when none is kept. Read before
    /// `current`: a rekey opened in the current epoch ends the previous one.
    pub previous: Vec<Vec<u8>>,
    /// Ids of keys stored for skipped frames of either epoch, at most 64
    /// each. A read about once a minute is enough.
    pub stored: Vec<Vec<u8>>,
}

/// Every session secret. Store only in Keychain/Keystore-protected storage.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct SessionBytes {
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for SessionBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionBytes({} bytes)", self.bytes.len())
    }
}

/// A payment request sealed for the wallet.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RequestSent {
    pub request_id: Vec<u8>,
    pub outgoing: Outgoing,
}

// ------------------------------------------------------------ app pairing

#[derive(uniffi::Object)]
pub struct AppPairing {
    inner: Mutex<core::handshake::AppPairing>,
    msg0: Outgoing,
    session: Mutex<Option<Arc<Session>>>,
    /// (return_link, ret_text) of a pairing of §2.2, once on_msg1 succeeds.
    handoff: Mutex<Option<(String, String)>>,
}

fn paired_session(slot: &Mutex<Option<Arc<Session>>>) -> Result<Arc<Session>> {
    lock(slot)?.clone().ok_or(ConnectError::State { detail: "pairing not complete".into() })
}

#[uniffi::export]
impl AppPairing {
    /// Creates an offer valid for `ttl_secs` (1..=300) from `now`.
    #[uniffi::constructor]
    pub fn new(route: MailboxRoute, app: AppHello, now: u64, ttl_secs: u64) -> Result<Arc<Self>> {
        let route = route.try_into()?;
        let (p, out) =
            core::handshake::AppPairing::new(&route, app.into(), now, ttl_secs, &mut OsEntropy)?;
        Ok(Arc::new(Self { inner: Mutex::new(p), msg0: out.into(), session: Mutex::new(None), handoff: Mutex::new(None) }))
    }

    /// Message 0, to PUT before the offer is shown.
    pub fn msg0(&self) -> Outgoing {
        self.msg0.clone()
    }

    pub fn offer(&self) -> Result<OfferInfo> {
        let p = lock(&self.inner)?;
        Ok(OfferInfo { text: p.offer_text()?, expiry: p.expiry(), msg1_id: p.msg1_id().to_vec() })
    }

    /// Accepts message 1. A frame that fails leaves the pairing usable;
    /// success consumes it.
    pub fn on_msg1(&self, fetched: Fetched, now: u64) -> Result<AppPaired> {
        let mut p = lock(&self.inner)?;
        from_mailbox(&fetched, p.msg1_id())?;
        let (paired, msg2) = p.on_msg1(&fetched.frame, now, &mut OsEntropy)?;
        let link = paired.session.app_hello().return_link.clone();
        let handoff = link.zip(paired.handoff_return);
        *lock(&self.handoff)? = handoff.clone();
        *lock(&self.session)? = Some(Arc::new(Session::wrap(paired.session)));
        Ok(AppPaired {
            wallet: (&paired.peer_hello).into(),
            confirmation_code: paired.confirmation_code,
            handoff: handoff.is_some(),
            msg2: msg2.into(),
        })
    }

    /// iOS (§2.2): whether `url`, opened in the app through its link, is
    /// this pairing's return. False means the wallet approved another
    /// session; the app does not confirm. Refused when the pairing is not
    /// one of §2.2.
    pub fn confirm_handoff_link(&self, url: String) -> Result<bool> {
        let h = lock(&self.handoff)?;
        let (link, ret) = h.as_ref().ok_or(ConnectError::State { detail: "not a handoff pairing".into() })?;
        Ok(core::handshake::handoff_return_link_matches(link, ret, &url))
    }

    /// Android (§2.2): whether the extra `zeconnect.extra.RETURN` is this
    /// pairing's return.
    pub fn confirm_handoff_extra(&self, ret_text: String) -> Result<bool> {
        let h = lock(&self.handoff)?;
        let (_, ret) = h.as_ref().ok_or(ConnectError::State { detail: "not a handoff pairing".into() })?;
        Ok(core::handshake::handoff_return_matches(ret, &ret_text))
    }

    /// The session, once `on_msg1` has succeeded.
    pub fn session(&self) -> Result<Arc<Session>> {
        paired_session(&self.session)
    }
}

// --------------------------------------------------------- wallet pairing

#[derive(uniffi::Object)]
pub struct WalletPairing {
    inner: Mutex<core::handshake::WalletPairing>,
    session: Mutex<Option<Arc<Session>>>,
    /// (return_link, ret_text) of a pairing of §2.2, once on_msg2 succeeds.
    handoff: Mutex<Option<(String, String)>>,
}

#[uniffi::export]
impl WalletPairing {
    /// Reads a scanned offer; refuses one that has expired at `now`.
    #[uniffi::constructor]
    pub fn from_offer_text(text: String, now: u64, wallet: WalletHello) -> Result<Arc<Self>> {
        let p = core::handshake::WalletPairing::from_offer_text(&text, now, wallet.into())?;
        Ok(Arc::new(Self { inner: Mutex::new(p), session: Mutex::new(None), handoff: Mutex::new(None) }))
    }

    pub fn offer(&self) -> Result<ScannedOffer> {
        let p = lock(&self.inner)?;
        Ok(ScannedOffer {
            app_name: p.app_name().to_owned(),
            route: p.route().into(),
            expiry: p.expiry(),
            msg0_id: p.msg0_id().to_vec(),
            msg2_id: p.msg2_id().to_vec(),
        })
    }

    /// Checks the app's key against the offer; returns message 1. Refused
    /// with `Expired` when `now` (unix seconds) is past the offer's expiry.
    pub fn on_msg0(&self, fetched: Fetched, now: u64) -> Result<Outgoing> {
        let mut p = lock(&self.inner)?;
        from_mailbox(&fetched, p.msg0_id())?;
        Ok(p.on_msg0(&fetched.frame, now, &mut OsEntropy)?.into())
    }

    /// The link that wakes the app once message 1 is stored (§2.2): the
    /// app's return link from message 0, then `#zeconnect1w`. iOS opens it
    /// as a Universal Link only; Android sends the RETURN intent with
    /// `wake_text` to the launching package instead. `None` when this is not
    /// a pairing of §2.2 or before `on_msg0`: the wallet then wakes nobody.
    pub fn wake_link(&self) -> Result<WakeLink> {
        Ok(WakeLink { link: lock(&self.inner)?.wake_link() })
    }

    /// Accepts message 2. A frame that fails leaves the pairing waiting;
    /// refused with `Expired` when `now` is past the offer's expiry.
    pub fn on_msg2(&self, fetched: Fetched, now: u64) -> Result<WalletPaired> {
        let mut p = lock(&self.inner)?;
        from_mailbox(&fetched, p.msg2_id())?;
        let paired = p.on_msg2(&fetched.frame, now)?;
        let handoff = paired.peer_hello.return_link.clone().zip(paired.handoff_return);
        *lock(&self.handoff)? = handoff.clone();
        *lock(&self.session)? = Some(Arc::new(Session::wrap(paired.session)));
        Ok(WalletPaired {
            app: (&paired.peer_hello).into(),
            confirmation_code: paired.confirmation_code,
            handoff: handoff.is_some(),
        })
    }

    /// The return of §2.2, called only after the person approves the app.
    /// Refused when the pairing is not one of §2.2.
    pub fn approve_handoff(&self) -> Result<HandoffReturn> {
        let h = lock(&self.handoff)?;
        let (link, ret) = h.as_ref().ok_or(ConnectError::State { detail: "not a handoff pairing".into() })?;
        Ok(HandoffReturn { link: core::handshake::handoff_return_link(link, ret), ret_text: ret.clone() })
    }

    /// The session, once `on_msg2` has succeeded.
    pub fn session(&self) -> Result<Arc<Session>> {
        paired_session(&self.session)
    }
}

// ----------------------------------------------------------------- session

#[derive(uniffi::Object)]
pub struct Session {
    inner: Mutex<core::session::Session>,
}

impl Session {
    fn wrap(s: core::session::Session) -> Self {
        Self { inner: Mutex::new(s) }
    }
}

#[uniffi::export]
impl Session {
    /// Restores a session from `to_bytes`.
    #[uniffi::constructor]
    pub fn from_bytes(saved: SessionBytes) -> Result<Arc<Self>> {
        Ok(Arc::new(Self::wrap(core::session::Session::from_bytes(&saved.bytes)?)))
    }

    pub fn to_bytes(&self) -> Result<SessionBytes> {
        Ok(SessionBytes { bytes: std::mem::take(&mut *lock(&self.inner)?.to_bytes()?) })
    }

    pub fn info(&self) -> Result<SessionInfo> {
        let s = lock(&self.inner)?;
        Ok(SessionInfo {
            role: match s.role() {
                core::session::Role::App => Role::App,
                core::session::Role::Wallet => Role::Wallet,
            },
            epoch: s.epoch(),
            revoked: s.is_revoked(),
            wallet: s.wallet_hello().into(),
            app: s.app_hello().into(),
            pending_requests: s.pending_requests().iter().map(|r| r.to_vec()).collect(),
            pending_queries: s.pending_queries().iter().map(|(q, _)| q.to_vec()).collect(),
            view_only: s.is_view_only(),
            granted: s.granted_modules().bits(),
            supported: s.supported_modules().bits(),
            full_history_since: s.full_history_since(),
            wallet_confirmed: s.wallet_confirmed(),
        })
    }

    pub fn poll_ids(&self, window: u64) -> Result<PollIds> {
        let s = lock(&self.inner)?;
        let bytes = |ids: Vec<[u8; 16]>| ids.into_iter().map(|i| i.to_vec()).collect();
        let core::session::PollIds { current, previous, stored } = s.poll_lists(window);
        Ok(PollIds {
            ids: bytes(s.poll_ids(window)),
            current: bytes(current),
            previous: bytes(previous),
            stored: bytes(stored),
        })
    }

    /// Decrypts and interprets a frame fetched from mailbox `id`.
    pub fn receive(&self, fetched: Fetched) -> Result<Event> {
        let id: [u8; 16] = fixed(&fetched.id, "mailbox id")?;
        Ok(lock(&self.inner)?.receive(&id, &fetched.frame, &mut OsEntropy)?.into())
    }

    /// App: one request paying every payee in one transaction (§6.2).
    /// `expires` is unix seconds, at most 14 days ahead, to a wallet that
    /// declared `lifecycle`, and 0 to any other; the wallet does not begin to
    /// sign the request after it (§6.7). Either one to the other wallet is
    /// refused.
    ///
    /// To a wallet that declared `lifecycle`, a payment or swap payment
    /// request is sent only once `SessionInfo.wallet_confirmed` is true or
    /// the wallet's return (§2.2) was taken. The return does not reach the
    /// session, so the host holds to that rule; it is not checked here.
    pub fn request_payment(&self, payments: Vec<PaymentSpec>, expires: u64) -> Result<RequestSent> {
        let specs: Vec<core::payment::PaymentSpec> = payments.into_iter().map(Into::into).collect();
        let (request_id, out) = lock(&self.inner)?.request_payment(&specs, expires, &mut OsEntropy)?;
        Ok(RequestSent { request_id: request_id.to_vec(), outgoing: out.into() })
    }

    /// Wallet: answers a request received in this session, once.
    pub fn send_result(&self, result: PaymentResult) -> Result<Outgoing> {
        let r: core::messages::PaymentResult = result.try_into()?;
        Ok(lock(&self.inner)?.send_result(&r)?.into())
    }

    /// App: sends a swap payment request (SWAP §2). Only to a wallet that
    /// declared `swaps`.
    pub fn request_swap_payment(&self, payment: SwapPaymentSpec) -> Result<RequestSent> {
        let req: core::messages::SwapPaymentRequest = payment.into();
        let (request_id, out) = lock(&self.inner)?.request_swap_payment(&req, &mut OsEntropy)?;
        Ok(RequestSent { request_id: request_id.to_vec(), outgoing: out.into() })
    }

    /// App: takes back a request without a result, a payment or a swap (§6.7).
    /// Only to a wallet that declared `lifecycle`. The request stays pending,
    /// neither paid nor unpaid, until its result or a status answer says
    /// which: `Broadcast` for a withdrawn request means it was paid. May be
    /// called again until then.
    pub fn withdraw_request(&self, request: RequestId) -> Result<Outgoing> {
        let rid: [u8; 16] = fixed(&request.request_id, "request id")?;
        Ok(lock(&self.inner)?.withdraw_request(&rid)?.into())
    }

    /// Wallet: tells the app that the person confirmed the pairing here
    /// (§6.7): the first frame a wallet that declared `lifecycle` sends, and
    /// sent before it receives any. Neither is checked here.
    pub fn confirm_pairing(&self) -> Result<Outgoing> {
        Ok(lock(&self.inner)?.confirm_pairing()?.into())
    }

    /// Wallet: answers a swap payment request received in this session, once.
    pub fn send_swap_result(&self, result: SwapPaymentResult) -> Result<Outgoing> {
        let r: core::messages::SwapPaymentResult = result.try_into()?;
        Ok(lock(&self.inner)?.send_swap_result(&r)?.into())
    }

    /// App: true for a request this session sent and has no result for, or
    /// one of the last SEEN_CAP it sent; false for one it never sent, such as
    /// one sealed by a state not saved before the app stopped (§3).
    pub fn sent_request(&self, request: RequestId) -> Result<bool> {
        let rid: [u8; 16] = fixed(&request.request_id, "request id")?;
        Ok(lock(&self.inner)?.sent_request(&rid)?)
    }

    /// App: asks the wallet what became of a request (§6.4). Only to a
    /// wallet that declared `queries`.
    pub fn query_request_status(&self, request: RequestId) -> Result<QuerySent> {
        let rid: [u8; 16] = fixed(&request.request_id, "request id")?;
        let (query_id, out) = lock(&self.inner)?.query_request_status(rid, &mut OsEntropy)?;
        Ok(QuerySent { query_id: query_id.to_vec(), outgoing: out.into() })
    }

    /// App: asks where 1..=90 transactions stand in the wallet's history
    /// (§6.5). Only to a wallet that declared `queries`.
    pub fn query_tx_status(&self, txids: TxIds) -> Result<QuerySent> {
        let ids = txids.txids.iter().map(|t| fixed(t, "txid")).collect::<Result<Vec<[u8; 32]>>>()?;
        let (query_id, out) = lock(&self.inner)?.query_tx_status(&ids, &mut OsEntropy)?;
        Ok(QuerySent { query_id: query_id.to_vec(), outgoing: out.into() })
    }

    /// Wallet: answers a RequestStatusQuery once, from the wallet's own record.
    pub fn answer_request_status(&self, answer: RequestStatusAnswer) -> Result<Outgoing> {
        let a: core::messages::RequestStatusAnswer = answer.try_into()?;
        Ok(lock(&self.inner)?.answer_request_status(&a)?.into())
    }

    /// Wallet: answers a TxStatusQuery once, from the wallet's own history.
    pub fn answer_tx_status(&self, answer: TxStatusAnswer) -> Result<Outgoing> {
        let a: core::messages::TxStatusAnswer = answer.try_into()?;
        Ok(lock(&self.inner)?.answer_tx_status(&a)?.into())
    }

    /// The request code (§6.2.1) of a request: the app shows it for a
    /// request it sent, the wallet on its approval screen for one it
    /// received. Refused after revoke, and for a session restored from
    /// bytes written before request codes existed.
    pub fn request_code(&self, request: RequestId) -> Result<RequestCode> {
        let rid: [u8; 16] = fixed(&request.request_id, "request id")?;
        Ok(RequestCode { code: lock(&self.inner)?.request_code(&rid)? })
    }

    /// True when this side should call `start_rekey` (§5.3): the epoch is
    /// due, or this side's offer has been outstanding for 14 days.
    pub fn rekey_due(&self, now: u64) -> Result<bool> {
        Ok(lock(&self.inner)?.rekey_due(now))
    }

    /// Sends a RekeyOffer: a fresh key, or the outstanding offer's key again
    /// once it has been outstanding for 14 days (§5.3).
    pub fn start_rekey(&self, now: u64) -> Result<Outgoing> {
        Ok(lock(&self.inner)?.start_rekey(now, &mut OsEntropy)?.into())
    }

    /// App: asks for `modules` (ACCESS §2), registry bits. An empty set
    /// asks for nothing and learns what the wallet supports. Only to a
    /// wallet that declared `access`.
    pub fn request_access(&self, modules: u32) -> Result<RequestSent> {
        let m = core::access::Modules::from_bits(modules);
        let (request_id, out) = lock(&self.inner)?.request_access(m, &mut OsEntropy)?;
        Ok(RequestSent { request_id: request_id.to_vec(), outgoing: out.into() })
    }

    /// Wallet: answers an AccessRequest, or reports a withdrawal (ACCESS §2.3).
    pub fn grant_access(&self, decision: AccessDecision) -> Result<Outgoing> {
        let rid = decision.request_id.as_deref().map(|r| fixed(r, "request id")).transpose()?;
        let (supported, granted) =
            (core::access::Modules::from_bits(decision.supported), core::access::Modules::from_bits(decision.granted));
        Ok(lock(&self.inner)?.grant_access(rid, supported, granted, decision.since)?.into())
    }

    /// App: asks for the session's own address (ACCESS §4).
    pub fn query_address(&self) -> Result<QuerySent> {
        let (query_id, out) = lock(&self.inner)?.query_address(&mut OsEntropy)?;
        Ok(QuerySent { query_id: query_id.to_vec(), outgoing: out.into() })
    }

    /// Wallet: answers an AddressQuery with a unified address of the
    /// session's own account, with an Orchard receiver and no transparent
    /// one (ACCESS §4).
    pub fn answer_address(&self, answer: AddressAnswer) -> Result<Outgoing> {
        let qid = fixed(&answer.query_id, "query id")?;
        Ok(lock(&self.inner)?.answer_address(qid, &answer.address)?.into())
    }

    /// App: asks for a sign-in (ACCESS §5). `request.query_id` is ignored;
    /// the returned one names the answer.
    pub fn request_sign_in(&self, request: SignInRequest) -> Result<QuerySent> {
        let nonce = fixed(&request.nonce, "nonce")?;
        let (query_id, out) = lock(&self.inner)?.request_sign_in(
            &request.origin,
            nonce,
            request.issued_at,
            request.expires,
            &request.algs,
            &mut OsEntropy,
        )?;
        Ok(QuerySent { query_id: query_id.to_vec(), outgoing: out.into() })
    }

    /// Wallet: answers a SignInRequest (ACCESS §5): every frame to PUT, in order.
    pub fn answer_sign_in(&self, mut decision: SignInDecision) -> Result<Frames> {
        use zeroize::Zeroize;
        let qid = fixed(&decision.query_id, "query id");
        let mut rnd = [0u8; 32];
        if decision.approved {
            OsEntropy.fill(&mut rnd);
        }
        let out = qid.and_then(|qid| {
            Ok(lock(&self.inner)?.answer_sign_in(qid, decision.approved, &decision.seed, decision.account, decision.now, rnd)?)
        });
        decision.seed.zeroize();
        rnd.zeroize();
        Ok(Frames { frames: out?.into_iter().map(Into::into).collect() })
    }

    /// App: asks for a page of history (ACCESS §6, §7); `cursor` 0 for the newest.
    pub fn query_history(&self, cursor: u64) -> Result<QuerySent> {
        let (query_id, out) = lock(&self.inner)?.query_history(cursor, &mut OsEntropy)?;
        Ok(QuerySent { query_id: query_id.to_vec(), outgoing: out.into() })
    }

    /// Wallet: answers a HistoryQuery once.
    pub fn answer_history(&self, answer: HistoryAnswer) -> Result<Outgoing> {
        let a: core::access::HistoryAnswer = answer.try_into()?;
        Ok(lock(&self.inner)?.answer_history(&a)?.into())
    }

    /// Sends Revoke and deletes the session keys (§5.4). A wallet first
    /// answers every pending request; an app withdraws them and waits, or
    /// tells the person their outcome will not be known.
    pub fn revoke(&self) -> Result<Outgoing> {
        Ok(lock(&self.inner)?.revoke()?.into())
    }

    /// Deletes the session keys on the peer's Revoke, once the frames behind
    /// it are read (`Event::RevokeBehind`).
    /// Refused unless that event was returned since the session was made or
    /// loaded.
    pub fn accept_revoke(&self) -> Result<()> {
        Ok(lock(&self.inner)?.accept_revoke()?)
    }
}

/// How this library was compiled. A release app refuses to run on a
/// library built for development: `dev_relay` accepts an http relay, and
/// `debug_assertions` marks an unoptimised build.
#[derive(uniffi::Record)]
pub struct BuildInfo {
    pub dev_relay: bool,
    pub debug_assertions: bool,
}

#[uniffi::export]
pub fn build_info() -> BuildInfo {
    BuildInfo { dev_relay: cfg!(feature = "dev-relay"), debug_assertions: cfg!(debug_assertions) }
}

// ------------------------------------------------------------ oblivious http

/// A mailbox operation (CONNECT §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MailboxOp {
    Put,
    Get,
    Delete,
}

/// Status and body of a mailbox answer, opened from its encapsulation.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MailboxAnswer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Bytes crossing the binding inside a record: uniffi-bindgen-dart 0.1.3
/// does not lower a bare `Vec<u8>` argument or return value the way uniffi
/// lifts it (the bytes arrive without their length prefix).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OhttpBytes {
    pub bytes: Vec<u8>,
}

/// `H("zeconnect/v1/ohttp-keys" || keys)` (CONNECT §3.1): the value an
/// offer carries for the gateway whose key configuration is `keys`.
#[uniffi::export]
pub fn ohttp_keys_hash(keys: OhttpBytes) -> OhttpBytes {
    OhttpBytes { bytes: core::ohttp::keys_hash(&keys.bytes).to_vec() }
}

/// One mailbox operation to seal: the gateway's key configuration as
/// fetched, the offer's `keys_hash`, the operation, the 16-byte id, and the
/// 4096-byte frame for a PUT (empty otherwise).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MailboxCall {
    pub keys: Vec<u8>,
    pub keys_hash: Vec<u8>,
    pub op: MailboxOp,
    pub id: Vec<u8>,
    pub frame: Vec<u8>,
}

/// One mailbox operation sealed for the directory's gateway (CONNECT §3.1).
/// POST `body()` to the offer's `ohttp_relay` as `message/ohttp-req`, then
/// `open()` the 200 answer's body.
#[derive(uniffi::Object)]
pub struct OhttpRequest {
    body: Vec<u8>,
    key: core::ohttp::ResponseKey,
}

#[uniffi::export]
impl OhttpRequest {
    /// Refuses `keys` whose hash is not `keys_hash`, a malformed key
    /// configuration, an id of other than 16 bytes, and a frame other than
    /// 4096 bytes for a PUT or empty otherwise.
    #[uniffi::constructor]
    pub fn new(call: MailboxCall) -> Result<Arc<Self>> {
        let op = match call.op {
            MailboxOp::Put => core::ohttp::Op::Put,
            MailboxOp::Get => core::ohttp::Op::Get,
            MailboxOp::Delete => core::ohttp::Op::Delete,
        };
        let (body, key) = core::ohttp::encapsulate(
            &call.keys,
            &fixed(&call.keys_hash, "keys_hash")?,
            op,
            &fixed(&call.id, "mailbox id")?,
            &call.frame,
        )?;
        Ok(Arc::new(OhttpRequest { body, key }))
    }

    pub fn body(&self) -> OhttpBytes {
        OhttpBytes { bytes: self.body.clone() }
    }

    /// Opens the gateway's encapsulated answer; refuses any other length or
    /// one that does not authenticate under this request's key.
    pub fn open(&self, response: OhttpBytes) -> Result<MailboxAnswer> {
        let (status, body) = self.key.open_mailbox(&response.bytes)?;
        Ok(MailboxAnswer { status, body })
    }
}

/// The text of a wake (§2.2), `zeconnect1w`: the fragment of a wake link,
/// or the value of the intent extra that carries one on Android.
#[uniffi::export]
pub fn wake_text() -> String {
    core::handshake::WAKE_TEXT.to_owned()
}

/// The link that wakes the side claiming `link` (§2.2): `link#zeconnect1w`.
/// The app opens it with the wallet's `link_prefix` once message 2 is
/// stored, and takes a link delivered through its own return link as a wake
/// only when it equals `handoff_wake_link(return_link)` exactly. A wake is
/// never a return and is not authenticated: it only says to read the
/// mailbox for the pairing in progress.
#[uniffi::export]
pub fn handoff_wake_link(link: String) -> String {
    core::handshake::handoff_wake_link(&link)
}

/// A plain single-payee `zcash:` URI for a wallet that is not paired.
#[uniffi::export]
pub fn single_payee_uri(payment: PaymentSpec, network: Network) -> Result<String> {
    Ok(core::payment::single_payee_uri(&payment.into(), network.into())?)
}

/// §6.2 rules 1, 2 and 7 for one address on `network`: a Unified Address with
/// an Orchard receiver, paid only when `nu63` (the paired wallet's
/// declaration). Any other address is refused as `NotShielded`, a transparent
/// one too; `check_any_payee` takes it.
#[uniffi::export]
pub fn check_payee(address: String, network: Network, nu63: bool) -> Result<CheckedPayee> {
    checked_payee(&address, network, nu63, false)
}

/// `check_payee`, and also a transparent P2PKH or P2SH address, which the
/// answer marks.
#[uniffi::export]
pub fn check_any_payee(address: String, network: Network, nu63: bool) -> Result<CheckedPayee> {
    checked_payee(&address, network, nu63, true)
}

fn checked_payee(address: &str, network: Network, nu63: bool, transparent: bool) -> Result<CheckedPayee> {
    let (address, transparent) = core::payment::check_payee(address, network.into(), nu63, transparent)?;
    Ok(CheckedPayee { address: address.encode(), transparent })
}

/// SWAP §2 rules 2-4 and the message's field lengths for one swap payment:
/// what `receive` holds a request to, for a request stored earlier.
/// `max_zat` is the limit the app declared at pairing. `expires` is not
/// compared with a clock; 0 is a request to a wallet without `lifecycle`.
#[uniffi::export]
pub fn check_swap_payment(payment: SwapPaymentSpec, max_zat: u64) -> Result<()> {
    let lifecycle = payment.expires != 0;
    core::messages::SwapPaymentRequest::from(payment).encode(max_zat, lifecycle)?;
    Ok(())
}
