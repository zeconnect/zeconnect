//! The wallet side of zeconnect (docs/CONNECT.md) for the demo page: it
//! pairs (§4), receives payment requests (§6.2) and answers each with a
//! payment result (§6.3), answers status queries (§6.4), and takes the
//! access modules and view-only pairing of docs/ACCESS.md. It holds no
//! spending key and no funds, so it builds no transaction: an approval is
//! answered `notBuilt` with the reason [`DEMO_REASON`], a refusal
//! `declined`. Its balance and account history are the fixed pretend ones
//! of [`PRETEND_HISTORY`]; its sign-in keys come from a seed the page keeps.
//!
//! No I/O: the page fetches through `js/mailbox.js` of `@zeconnect/web`.
//! The clock is the page's, as Unix seconds (`BigInt`).

use js_sys::Uint8Array;
use qrcode::QrCode;
use qrcode::render::svg;
use wasm_bindgen::prelude::*;
use zcash_address::unified::{self, Encoding, Receiver, Revision, Uitem};
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zeconnect as core;
use zeconnect::access::{CanPay, CanPayAnswer, HistoryAnswer, HistoryEntry, HistoryState, Modules};
use zeconnect::crypto::{Entropy, OsEntropy};
use zeconnect::messages::{Network, PaymentResult, RequestState, RequestStatusAnswer, ResultStatus, WalletHello};

/// The reason sent with an approved request's result.
pub const DEMO_REASON: &str = "approved in a demo wallet, which holds no funds";

/// The pretend account: (days ago, zatoshi in, zatoshi out), newest first.
/// Its balance, the sum, is [`PRETEND_BALANCE_ZAT`].
pub const PRETEND_HISTORY: [(u64, u64, u64); 6] = [
    (2, 25_000_000, 0),
    (5, 0, 4_000_000),
    (9, 100_000_000, 0),
    (14, 0, 12_000_000),
    (21, 0, 30_000_000),
    (28, 50_000_000, 0),
];

/// 1.29 ZEC: what [`PRETEND_HISTORY`] adds up to.
pub const PRETEND_BALANCE_ZAT: u64 = 129_000_000;

/// The fee a `canPay` answer adds to the amount asked about.
pub const PRETEND_FEE_ZAT: u64 = 10_000;

/// The pretend chain tip, and the blocks a day (75-second blocks).
const PRETEND_TIP: u32 = 3_400_000;
const BLOCKS_A_DAY: u32 = 1_152;

fn err(e: core::Error) -> JsError {
    JsError::new(&format!("{e:?}"))
}

fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], JsError> {
    b.try_into().map_err(|_| JsError::new(&format!("Malformed(\"{what} must be {N} bytes\")")))
}

/// A frame to PUT at mailbox `id` (16 bytes).
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct Outgoing {
    pub id: Vec<u8>,
    pub frame: Vec<u8>,
}

impl From<core::Outgoing> for Outgoing {
    fn from(o: core::Outgoing) -> Self {
        Self { id: o.id.to_vec(), frame: o.frame }
    }
}

/// The mailbox route an offer names (§2): the directory, its Oblivious
/// HTTP relay, and the 32-byte hash of the gateway's key configuration.
#[wasm_bindgen(getter_with_clone)]
pub struct Route {
    pub relay: String,
    #[wasm_bindgen(js_name = ohttpRelay)]
    pub ohttp_relay: String,
    #[wasm_bindgen(js_name = keysHash)]
    pub keys_hash: Vec<u8>,
}

/// The wallet's side of one pairing, from the app's offer text.
#[wasm_bindgen]
pub struct WalletPairing {
    inner: core::handshake::WalletPairing,
    session: Option<core::session::Session>,
}

#[wasm_bindgen]
impl WalletPairing {
    /// Reads an offer; refuses one that has expired at `now`. The wallet
    /// declares `wallet_name`, testnet, payments to several recipients in
    /// one transaction, Orchard receivers included, status queries, the
    /// access modules and view-only pairing (§6.1, ACCESS §1).
    #[wasm_bindgen(constructor)]
    pub fn new(offer_text: &str, now: u64, wallet_name: String) -> Result<WalletPairing, JsError> {
        use core::messages::{CAP_ACCESS, CAP_MULTI_RECIPIENT, CAP_NU63, CAP_QUERIES, CAP_VIEW_ONLY};
        let hello = WalletHello {
            wallet_name,
            network: Network::Test,
            caps: CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES | CAP_ACCESS | CAP_VIEW_ONLY,
            max_payments: 0,
        };
        let inner = core::handshake::WalletPairing::from_offer_text(offer_text, now, hello).map_err(err)?;
        Ok(Self { inner, session: None })
    }

    /// The name the app gave in its offer.
    #[wasm_bindgen(js_name = appName)]
    pub fn app_name(&self) -> String {
        self.inner.app_name().to_owned()
    }

    /// The route to reach the app's mailbox.
    pub fn route(&self) -> Route {
        let r = self.inner.route();
        Route { relay: r.relay, ohttp_relay: r.ohttp_relay, keys_hash: r.keys_hash.to_vec() }
    }

    /// Mailbox id to GET for message 0.
    #[wasm_bindgen(js_name = msg0Id)]
    pub fn msg0_id(&self) -> Vec<u8> {
        self.inner.msg0_id().to_vec()
    }

    /// Mailbox id to GET for message 2.
    #[wasm_bindgen(js_name = msg2Id)]
    pub fn msg2_id(&self) -> Vec<u8> {
        self.inner.msg2_id().to_vec()
    }

    /// Checks the app's key against the offer; returns message 1 to PUT.
    #[wasm_bindgen(js_name = onMsg0)]
    pub fn on_msg0(&mut self, frame: &[u8], now: u64) -> Result<Outgoing, JsError> {
        Ok(self.inner.on_msg0(frame, now, &mut OsEntropy).map_err(err)?.into())
    }

    /// Accepts message 2; returns the confirmation code (§4.4) to compare
    /// with the one the app shows. A frame that fails leaves the pairing
    /// waiting.
    #[wasm_bindgen(js_name = onMsg2)]
    pub fn on_msg2(&mut self, frame: &[u8], now: u64) -> Result<String, JsError> {
        let paired = self.inner.on_msg2(frame, now).map_err(err)?;
        self.session = Some(paired.session);
        Ok(paired.confirmation_code)
    }

    /// The session, once `onMsg2` has succeeded; it is handed out once.
    #[wasm_bindgen(js_name = takeSession)]
    pub fn take_session(&mut self) -> Result<WalletSession, JsError> {
        let mut receiver = [0u8; 43];
        OsEntropy.fill(&mut receiver);
        self.session
            .take()
            .map(|inner| WalletSession { inner, receiver })
            .ok_or_else(|| JsError::new("State(\"pairing not complete\")"))
    }

    /// True when the app paired view only (ACCESS §3): it cannot ask for
    /// any payment. Known once `onMsg2` has succeeded.
    #[wasm_bindgen(js_name = viewOnly)]
    pub fn view_only(&self) -> Result<bool, JsError> {
        self.session
            .as_ref()
            .map(|s| s.is_view_only())
            .ok_or_else(|| JsError::new("State(\"pairing not complete\")"))
    }
}

/// One payee of a request that passed every §6.2 rule.
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct Payment {
    pub address: String,
    #[wasm_bindgen(js_name = amountZat)]
    pub amount_zat: u64,
    pub label: Option<String>,
}

/// What a received frame carried. `kind` is "paymentRequest" (`requestId`,
/// `payments`), "requestStatusQuery" (`queryId`, `requestId`),
/// "accessRequest" (`requestId`, `modules`), "addressQuery" (`queryId`),
/// "signInRequest" (`queryId`, `origin`), "historyQuery" (`queryId`,
/// `full`), "canPayQuery" (`queryId`, `zat`), "rekeyed" (`reply` when
/// there is a frame to PUT), "revoked", "ignored", or "other" for a message
/// this wallet does not take.
#[wasm_bindgen(getter_with_clone)]
pub struct WalletEvent {
    pub kind: String,
    #[wasm_bindgen(js_name = requestId)]
    pub request_id: Option<Vec<u8>>,
    #[wasm_bindgen(js_name = queryId)]
    pub query_id: Option<Vec<u8>>,
    pub payments: Option<Vec<Payment>>,
    /// The modules an access request asks for (ACCESS §2.1 bits).
    pub modules: Option<u32>,
    pub origin: Option<String>,
    pub full: Option<bool>,
    pub zat: Option<u64>,
    pub reply: Option<Outgoing>,
}

impl WalletEvent {
    fn kind(kind: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            request_id: None,
            query_id: None,
            payments: None,
            modules: None,
            origin: None,
            full: None,
            zat: None,
            reply: None,
        }
    }

    fn query(kind: &str, query_id: [u8; 16]) -> Self {
        Self { query_id: Some(query_id.to_vec()), ..Self::kind(kind) }
    }
}

/// A paired session, wallet side.
#[wasm_bindgen]
pub struct WalletSession {
    inner: core::session::Session,
    /// The Orchard receiver of this session's own address (ACCESS §4):
    /// random, so no other session is given it. No key exists for it.
    receiver: [u8; 43],
}

#[wasm_bindgen]
impl WalletSession {
    /// Mailbox ids to GET for frames from the app, at most `window` ahead.
    #[wasm_bindgen(js_name = pollIds)]
    pub fn poll_ids(&self, window: u64) -> Vec<Uint8Array> {
        self.inner.poll_ids(window).iter().map(|id| Uint8Array::from(&id[..])).collect()
    }

    /// Opens a frame fetched from mailbox `id` (16 bytes).
    pub fn receive(&mut self, id: &[u8], frame: &[u8]) -> Result<WalletEvent, JsError> {
        use core::session::Event as E;
        let id = fixed::<16>(id, "mailbox id")?;
        Ok(match self.inner.receive(&id, frame, &mut OsEntropy).map_err(err)? {
            E::PaymentRequest { request_id, payments, .. } => WalletEvent {
                request_id: Some(request_id.to_vec()),
                payments: Some(
                    payments
                        .into_iter()
                        .map(|p| Payment { address: p.address, amount_zat: p.amount_zat, label: p.label })
                        .collect(),
                ),
                ..WalletEvent::kind("paymentRequest")
            },
            E::RequestStatusQuery(q) => WalletEvent {
                request_id: Some(q.request_id.to_vec()),
                ..WalletEvent::query("requestStatusQuery", q.query_id)
            },
            E::AccessRequest(r) => WalletEvent {
                request_id: Some(r.request_id.to_vec()),
                modules: Some(r.modules.bits()),
                ..WalletEvent::kind("accessRequest")
            },
            E::AddressQuery(q) => WalletEvent::query("addressQuery", q.query_id),
            E::SignInRequest(r) => WalletEvent { origin: Some(r.origin), ..WalletEvent::query("signInRequest", r.query_id) },
            E::HistoryQuery { query, full } => WalletEvent { full: Some(full), ..WalletEvent::query("historyQuery", query.query_id) },
            E::CanPayQuery(q) => WalletEvent { zat: Some(q.zat), ..WalletEvent::query("canPayQuery", q.query_id) },
            E::Rekeyed { reply, .. } => WalletEvent { reply: reply.map(Into::into), ..WalletEvent::kind("rekeyed") },
            E::Revoked => WalletEvent::kind("revoked"),
            E::Ignored => WalletEvent::kind("ignored"),
            _ => WalletEvent::kind("other"),
        })
    }

    /// The result of request `request_id` (§6.3): `notBuilt` with
    /// [`DEMO_REASON`] when the person approved, `declined` otherwise.
    #[wasm_bindgen(js_name = sendResult)]
    pub fn send_result(&mut self, request_id: &[u8], approved: bool) -> Result<Outgoing, JsError> {
        let (status, reason) =
            if approved { (ResultStatus::NotBuilt, DEMO_REASON.to_owned()) } else { (ResultStatus::Declined, String::new()) };
        let result = PaymentResult { request_id: fixed(request_id, "request id")?, status, txid: [0; 32], reason };
        Ok(self.inner.send_result(&result).map_err(err)?.into())
    }

    /// Answers a status query (§6.4) for a request this wallet answered:
    /// `notBuilt` when the person approved it, `declined` otherwise.
    #[wasm_bindgen(js_name = answerRequestStatus)]
    pub fn answer_request_status(&mut self, query_id: &[u8], request_id: &[u8], approved: bool) -> Result<Outgoing, JsError> {
        let answer = RequestStatusAnswer {
            query_id: fixed(query_id, "query id")?,
            request_id: fixed(request_id, "request id")?,
            state: if approved { RequestState::NotBuilt } else { RequestState::Declined },
            txid: [0; 32],
            height: 0,
        };
        Ok(self.inner.answer_request_status(&answer).map_err(err)?.into())
    }

    /// True when the app paired view only (ACCESS §3).
    #[wasm_bindgen(js_name = viewOnly)]
    pub fn view_only(&self) -> bool {
        self.inner.is_view_only()
    }

    /// The modules this session holds (ACCESS §2.1 bits).
    pub fn granted(&self) -> u32 {
        self.inner.granted_modules().bits()
    }

    /// `fullHistory`'s start while it is granted, else 0.
    pub fn since(&self) -> u64 {
        self.inner.full_history_since()
    }

    /// Answers access request `request_id` with the whole set `granted`
    /// (ACCESS §2.2): what the session held plus what the person chose.
    /// `since` is `fullHistory`'s start when it is granted, else 0. Every
    /// module is supported.
    #[wasm_bindgen(js_name = grantAccess)]
    pub fn grant_access(&mut self, request_id: &[u8], granted: u32, since: u64) -> Result<Outgoing, JsError> {
        let rid = fixed(request_id, "request id")?;
        let out = self.inner.grant_access(Some(rid), Modules::KNOWN, Modules::from_bits(granted), since).map_err(err)?;
        Ok(out.into())
    }

    /// Withdraws modules (ACCESS §2.3): `granted` is the set that remains.
    pub fn withdraw(&mut self, granted: u32) -> Result<Outgoing, JsError> {
        let keep = Modules::from_bits(granted);
        let since = if keep.contains(Modules::FULL_HISTORY) { self.inner.full_history_since() } else { 0 };
        Ok(self.inner.grant_access(None, Modules::KNOWN, keep, since).map_err(err)?.into())
    }

    /// This session's own address (ACCESS §4): a testnet unified address
    /// with one Orchard receiver, the same for the life of the session.
    pub fn address(&self) -> String {
        unified::Address::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(self.receiver))])
            .expect("one shielded receiver")
            .encode(&NetworkType::Test)
    }

    /// Answers an address query with [`Self::address`].
    #[wasm_bindgen(js_name = answerAddress)]
    pub fn answer_address(&mut self, query_id: &[u8]) -> Result<Outgoing, JsError> {
        let address = self.address();
        Ok(self.inner.answer_address(fixed(query_id, "query id")?, &address).map_err(err)?.into())
    }

    /// Answers a sign-in request (ACCESS §5): signed with the key of its
    /// origin derived from `seed` (account 0) when `approved`, declined
    /// otherwise. Returns the frames to PUT, in order.
    #[wasm_bindgen(js_name = answerSignIn)]
    pub fn answer_sign_in(&mut self, query_id: &[u8], approved: bool, seed: &[u8], now: u64) -> Result<Vec<Outgoing>, JsError> {
        let mut rnd = [0u8; 32];
        OsEntropy.fill(&mut rnd);
        let out = self.inner.answer_sign_in(fixed(query_id, "query id")?, approved, seed, 0, now, rnd).map_err(err)?;
        Ok(out.into_iter().map(Into::into).collect())
    }

    /// Answers a history query (ACCESS §6, §7) from the pretend account.
    /// Under `fullHistory` it is every entry of [`PRETEND_HISTORY`] from
    /// the grant's `since` on; under `appHistory` it is this session's own
    /// transactions since `paired_at`, and a demo wallet builds none.
    #[wasm_bindgen(js_name = answerHistory)]
    pub fn answer_history(&mut self, query_id: &[u8], full: bool, paired_at: u64, now: u64) -> Result<Outgoing, JsError> {
        let since = if full { self.inner.full_history_since() } else { paired_at };
        let entries = if full { pretend_entries(since, now) } else { Vec::new() };
        let answer = HistoryAnswer { query_id: fixed(query_id, "query id")?, read: true, since, next: 0, entries };
        Ok(self.inner.answer_history(&answer).map_err(err)?.into())
    }

    /// Answers a canPay query (ACCESS §8) against [`PRETEND_BALANCE_ZAT`]:
    /// yes when the balance covers `zat` and [`PRETEND_FEE_ZAT`]. Past four
    /// amounts in a day the answer is `limited`. Returns the answer given
    /// ("yes", "no" or "limited") and the frame.
    #[wasm_bindgen(js_name = answerCanPay)]
    pub fn answer_can_pay(&mut self, query_id: &[u8], zat: u64, now: u64) -> Result<CanPayReply, JsError> {
        let query_id = fixed(query_id, "query id")?;
        let yes = zat.checked_add(PRETEND_FEE_ZAT).is_some_and(|need| need <= PRETEND_BALANCE_ZAT);
        let answer = if yes { CanPay::Yes } else { CanPay::No };
        let (answer, out) = match self.inner.answer_can_pay(&CanPayAnswer { query_id, answer }, now) {
            Ok(out) => (answer, out),
            Err(core::Error::Access(_)) => {
                let out = self.inner.answer_can_pay(&CanPayAnswer { query_id, answer: CanPay::Limited }, now).map_err(err)?;
                (CanPay::Limited, out)
            }
            Err(e) => return Err(err(e)),
        };
        let answer = match answer {
            CanPay::Yes => "yes",
            CanPay::No => "no",
            _ => "limited",
        };
        Ok(CanPayReply { answer: answer.to_owned(), outgoing: out.into() })
    }

    /// Ends the session (§5.4); the frame tells the app.
    pub fn revoke(&mut self) -> Result<Outgoing, JsError> {
        Ok(self.inner.revoke().map_err(err)?.into())
    }

    /// The request code (§6.2.1) the app also shows for `request_id`.
    #[wasm_bindgen(js_name = requestCode)]
    pub fn request_code(&self, request_id: &[u8]) -> Result<String, JsError> {
        self.inner.request_code(&fixed(request_id, "request id")?).map_err(err)
    }
}

/// What [`WalletSession::answer_can_pay`] answered, and the frame to PUT.
#[wasm_bindgen(getter_with_clone)]
pub struct CanPayReply {
    pub answer: String,
    pub outgoing: Outgoing,
}

/// [`PRETEND_HISTORY`] from `since` on, as history entries at `now`. Each
/// txid is made from the entry's day and amounts: pretend, never on chain.
fn pretend_entries(since: u64, now: u64) -> Vec<HistoryEntry> {
    PRETEND_HISTORY
        .iter()
        .map(|&(days, in_zat, out_zat)| {
            let mut txid = [0u8; 32];
            let mut x = days.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ in_zat ^ out_zat.rotate_left(32);
            for b in txid.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            let ago = u32::try_from(days).unwrap_or(u32::MAX).saturating_mul(BLOCKS_A_DAY);
            HistoryEntry {
                txid,
                state: HistoryState::Mined,
                height: PRETEND_TIP.saturating_sub(ago).max(1),
                time: now.saturating_sub(days * 86_400),
                in_zat,
                out_zat,
            }
        })
        .filter(|e| e.time >= since)
        .collect()
}

/// A testnet Sapling address whose 43-byte receiver is `tag` repeated. No
/// spending key exists for it: it is the demo's payee, never paid.
#[wasm_bindgen(js_name = demoAddress)]
pub fn demo_address(tag: u8) -> String {
    ZcashAddress::from_sapling(NetworkType::Test, [tag; 43]).encode()
}

/// `text` as a QR code, an SVG document drawn in `dark` on `light`.
#[wasm_bindgen(js_name = qrSvg)]
pub fn qr_svg(text: &str, dark: &str, light: &str) -> Result<String, JsError> {
    let code = QrCode::new(text.as_bytes()).map_err(|e| JsError::new(&format!("Qr(\"{e}\")")))?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(240, 240)
        .dark_color(svg::Color(dark))
        .light_color(svg::Color(light))
        .build())
}
