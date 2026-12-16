//! The app side of zeconnect (docs/CONNECT.md) for a web page, through
//! wasm-bindgen: pairing (§2, §4), payment requests and their results
//! (§6.2, §6.3), request status queries (§6.4), rekey (§5.3) and revoke
//! (§5.4), and the Oblivious HTTP sealing of mailbox operations (§3.1).
//! The wallet side is not here.
//!
//! No I/O: the page fetches (`js/mailbox.js`). Randomness is the browser's
//! `crypto.getRandomValues`; the clock is the page's, passed as Unix seconds
//! (`BigInt`). Bytes cross as `Uint8Array`, amounts as `BigInt` zatoshi.
//! A refusal throws an `Error` whose message names the core's error.
//!
//! Every method that changes a `Session` changes its secrets; the page
//! stores `Session.toBytes()` after each such call and sends the frame the
//! call sealed only once that store has completed (CONNECT §3).

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeconnect as core;
use zeconnect::crypto::OsEntropy;

fn err(e: core::Error) -> JsError {
    JsError::new(&format!("{e:?}"))
}

fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], JsError> {
    b.try_into().map_err(|_| JsError::new(&format!("Malformed(\"{what} must be {N} bytes\")")))
}

fn state(detail: &str) -> JsError {
    JsError::new(&format!("State(\"{detail}\")"))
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

/// A completed pairing (§4): what the wallet declared (§6.1), the code
/// both screens show, and message 2 to PUT.
#[wasm_bindgen(getter_with_clone)]
pub struct Paired {
    #[wasm_bindgen(js_name = walletName)]
    pub wallet_name: String,
    /// "main", "test" or "regtest".
    pub network: String,
    #[wasm_bindgen(js_name = multiRecipient)]
    pub multi_recipient: bool,
    /// Orchard receivers may be paid (§6.2 rule 7).
    pub nu63: bool,
    /// The wallet answers `queryRequestStatus`.
    pub queries: bool,
    /// Most payments in one request; 0 for no declared limit.
    #[wasm_bindgen(js_name = maxPayments)]
    pub max_payments: u16,
    /// Shown beside the wallet's; the person confirms they match (§4.5).
    #[wasm_bindgen(js_name = confirmationCode)]
    pub confirmation_code: String,
    pub msg2: Outgoing,
}

fn network(n: core::messages::Network) -> String {
    use core::messages::Network as N;
    match n {
        N::Main => "main",
        N::Test => "test",
        N::Regtest => "regtest",
    }
    .to_owned()
}

/// The app's side of one pairing.
#[wasm_bindgen]
pub struct AppPairing {
    inner: core::handshake::AppPairing,
    msg0: core::Outgoing,
    session: Option<core::session::Session>,
}

#[wasm_bindgen]
impl AppPairing {
    /// An offer valid for `ttl_secs` (1..=300) from `now`, for the mailbox
    /// at `relay` reached through `ohttp_relay`, whose gateway key
    /// configuration hashes to `keys_hash` (32 bytes). `max_zat` is the
    /// largest total one request may ask for.
    #[wasm_bindgen(constructor)]
    pub fn new(
        relay: String,
        ohttp_relay: String,
        keys_hash: &[u8],
        app_name: String,
        max_zat: u64,
        now: u64,
        ttl_secs: u64,
    ) -> Result<AppPairing, JsError> {
        let route = core::offer::Route { relay, ohttp_relay, keys_hash: fixed(keys_hash, "keys_hash")? };
        let hello = core::messages::AppHello { app_name, max_zat, return_link: None };
        let (inner, msg0) =
            core::handshake::AppPairing::new(&route, hello, now, ttl_secs, &mut OsEntropy).map_err(err)?;
        Ok(Self { inner, msg0, session: None })
    }

    /// Message 0, to PUT before the offer is shown.
    pub fn msg0(&self) -> Outgoing {
        self.msg0.clone().into()
    }

    /// The `zeconnect1:` offer text, for a QR code or a link.
    #[wasm_bindgen(js_name = offerText)]
    pub fn offer_text(&self) -> Result<String, JsError> {
        self.inner.offer_text().map_err(err)
    }

    /// Unix seconds; the offer is refused after it.
    pub fn expiry(&self) -> u64 {
        self.inner.expiry()
    }

    /// Mailbox id to GET until message 1 is there.
    #[wasm_bindgen(js_name = msg1Id)]
    pub fn msg1_id(&self) -> Vec<u8> {
        self.inner.msg1_id().to_vec()
    }

    /// Accepts message 1 fetched from mailbox `id`. A frame that fails
    /// leaves the pairing usable; success consumes it. Then PUT `msg2`.
    #[wasm_bindgen(js_name = onMsg1)]
    pub fn on_msg1(&mut self, id: &[u8], frame: &[u8], now: u64) -> Result<Paired, JsError> {
        if fixed::<16>(id, "mailbox id")? != self.inner.msg1_id() {
            return Err(JsError::new("Malformed(\"frame from another mailbox id\")"));
        }
        let (paired, msg2) = self.inner.on_msg1(frame, now, &mut OsEntropy).map_err(err)?;
        let h = &paired.peer_hello;
        let out = Paired {
            wallet_name: h.wallet_name.clone(),
            network: network(h.network),
            multi_recipient: h.multi_recipient(),
            nu63: h.nu63(),
            queries: h.queries(),
            max_payments: h.max_payments(),
            confirmation_code: paired.confirmation_code,
            msg2: msg2.into(),
        };
        self.session = Some(paired.session);
        Ok(out)
    }

    /// The session, once `onMsg1` has succeeded; it is handed out once.
    #[wasm_bindgen(js_name = takeSession)]
    pub fn take_session(&mut self) -> Result<Session, JsError> {
        self.session.take().map(|inner| Session { inner }).ok_or_else(|| state("pairing not complete"))
    }
}

/// One payee of a request (§6.2): a shielded address, an amount in
/// zatoshi, and an optional label for the wallet's approval screen.
#[wasm_bindgen]
pub struct Payee {
    inner: core::payment::PaymentSpec,
}

#[wasm_bindgen]
impl Payee {
    #[wasm_bindgen(constructor)]
    pub fn new(address: String, amount_zat: u64, label: Option<String>) -> Payee {
        Payee { inner: core::payment::PaymentSpec { address, amount_zat, label } }
    }
}

/// A request or query sealed for the wallet: its 16-byte id and the frame.
#[wasm_bindgen(getter_with_clone)]
pub struct Sent {
    pub id: Vec<u8>,
    pub outgoing: Outgoing,
}

/// What a received frame carried. `kind` is one of:
/// - "paymentResult": `requestId`, `status` (broadcast, declined, notBuilt,
///   builtUnsent), `txid` (32 bytes, explorer order; all zero when there
///   is none), `reason`;
/// - "requestStatus": `queryId`, `requestId`, `status` (as above, or mined,
///   expired, unknown), `txid`, `height` (above zero for mined);
/// - "rekeyed": `epoch`, and `reply` when there is a frame to PUT;
/// - "revoked", "ignored";
/// - "swapPaymentResult", "txStatus": answers to requests this binding
///   does not send, without their fields.
#[wasm_bindgen(getter_with_clone)]
pub struct Event {
    pub kind: String,
    #[wasm_bindgen(js_name = requestId)]
    pub request_id: Option<Vec<u8>>,
    #[wasm_bindgen(js_name = queryId)]
    pub query_id: Option<Vec<u8>>,
    pub status: Option<String>,
    pub txid: Option<Vec<u8>>,
    pub height: Option<u32>,
    pub reason: Option<String>,
    pub epoch: Option<u32>,
    pub reply: Option<Outgoing>,
}

impl Event {
    fn kind(kind: &str) -> Self {
        Event {
            kind: kind.to_owned(),
            request_id: None,
            query_id: None,
            status: None,
            txid: None,
            height: None,
            reason: None,
            epoch: None,
            reply: None,
        }
    }
}

fn result_status(s: core::messages::ResultStatus) -> &'static str {
    use core::messages::ResultStatus as S;
    match s {
        S::Broadcast => "broadcast",
        S::Declined => "declined",
        S::NotBuilt => "notBuilt",
        S::BuiltUnsent => "builtUnsent",
    }
}

fn request_state(s: core::messages::RequestState) -> &'static str {
    use core::messages::RequestState as S;
    match s {
        S::Broadcast => "broadcast",
        S::Declined => "declined",
        S::NotBuilt => "notBuilt",
        S::BuiltUnsent => "builtUnsent",
        S::Mined => "mined",
        S::Expired => "expired",
        S::Unknown => "unknown",
    }
}

impl From<core::session::Event> for Event {
    fn from(e: core::session::Event) -> Self {
        use core::session::Event as E;
        match e {
            E::PaymentResult(r) => Event {
                request_id: Some(r.request_id.to_vec()),
                status: Some(result_status(r.status).to_owned()),
                txid: Some(r.txid.to_vec()),
                reason: Some(r.reason),
                ..Event::kind("paymentResult")
            },
            E::RequestStatus(a) => Event {
                query_id: Some(a.query_id.to_vec()),
                request_id: Some(a.request_id.to_vec()),
                status: Some(request_state(a.state).to_owned()),
                txid: Some(a.txid.to_vec()),
                height: Some(a.height),
                ..Event::kind("requestStatus")
            },
            E::Rekeyed { epoch, reply } => {
                Event { epoch: Some(epoch), reply: reply.map(Into::into), ..Event::kind("rekeyed") }
            }
            E::Revoked => Event::kind("revoked"),
            E::Ignored => Event::kind("ignored"),
            E::SwapPaymentResult(_) => Event::kind("swapPaymentResult"),
            E::TxStatus(_) => Event::kind("txStatus"),
            // Wallet-side events: an app session refuses their frames.
            E::PaymentRequest { .. } => Event::kind("paymentRequest"),
            E::SwapPaymentRequest(_) => Event::kind("swapPaymentRequest"),
            E::RequestStatusQuery(_) => Event::kind("requestStatusQuery"),
            E::TxStatusQuery(_) => Event::kind("txStatusQuery"),
        }
    }
}

/// A paired session, app side.
#[wasm_bindgen]
pub struct Session {
    inner: core::session::Session,
}

#[wasm_bindgen]
impl Session {
    /// Restores a session from `toBytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(saved: &[u8]) -> Result<Session, JsError> {
        Ok(Session { inner: core::session::Session::from_bytes(saved).map_err(err)? })
    }

    /// Every session secret, to store and restore.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Result<Vec<u8>, JsError> {
        Ok(std::mem::take(&mut *self.inner.to_bytes().map_err(err)?))
    }

    /// Mailbox ids to GET for frames from the wallet, skipped ids first,
    /// at most `window` ahead.
    #[wasm_bindgen(js_name = pollIds)]
    pub fn poll_ids(&self, window: u64) -> Vec<Uint8Array> {
        self.inner.poll_ids(window).iter().map(|id| Uint8Array::from(&id[..])).collect()
    }

    /// Opens a frame fetched from mailbox `id` (16 bytes).
    pub fn receive(&mut self, id: &[u8], frame: &[u8]) -> Result<Event, JsError> {
        let id = fixed::<16>(id, "mailbox id")?;
        Ok(self.inner.receive(&id, frame, &mut OsEntropy).map_err(err)?.into())
    }

    /// One request paying every payee in one transaction (§6.2).
    #[wasm_bindgen(js_name = requestPayment)]
    pub fn request_payment(&mut self, payees: Vec<Payee>) -> Result<Sent, JsError> {
        let specs: Vec<_> = payees.into_iter().map(|p| p.inner).collect();
        let (id, out) = self.inner.request_payment(&specs, &mut OsEntropy).map_err(err)?;
        Ok(Sent { id: id.to_vec(), outgoing: out.into() })
    }

    /// The request code (§6.2.1) the wallet also shows for `request_id`.
    #[wasm_bindgen(js_name = requestCode)]
    pub fn request_code(&self, request_id: &[u8]) -> Result<String, JsError> {
        self.inner.request_code(&fixed(request_id, "request id")?).map_err(err)
    }

    /// Asks the wallet what became of a request this session sent (§6.4);
    /// only when the wallet declared `queries`.
    #[wasm_bindgen(js_name = queryRequestStatus)]
    pub fn query_request_status(&mut self, request_id: &[u8]) -> Result<Sent, JsError> {
        let (id, out) =
            self.inner.query_request_status(fixed(request_id, "request id")?, &mut OsEntropy).map_err(err)?;
        Ok(Sent { id: id.to_vec(), outgoing: out.into() })
    }

    /// True when this side should call `startRekey` (§5.3).
    #[wasm_bindgen(js_name = rekeyDue)]
    pub fn rekey_due(&mut self, now: u64) -> bool {
        self.inner.rekey_due(now)
    }

    /// A rekey offer to PUT (§5.3).
    #[wasm_bindgen(js_name = startRekey)]
    pub fn start_rekey(&mut self, now: u64) -> Result<Outgoing, JsError> {
        Ok(self.inner.start_rekey(now, &mut OsEntropy).map_err(err)?.into())
    }

    /// A Revoke to PUT; the session keys are deleted (§5.4).
    pub fn revoke(&mut self) -> Result<Outgoing, JsError> {
        Ok(self.inner.revoke().map_err(err)?.into())
    }
}

/// `H("zeconnect/v1/ohttp-keys" || keys)` (§3.1): the 32 bytes an offer
/// carries for the gateway whose key configuration is `keys`.
#[wasm_bindgen(js_name = ohttpKeysHash)]
pub fn ohttp_keys_hash(keys: &[u8]) -> Vec<u8> {
    core::ohttp::keys_hash(keys).to_vec()
}

/// Status and body of a mailbox answer.
#[wasm_bindgen(getter_with_clone)]
pub struct MailboxAnswer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// One mailbox operation sealed for the directory's gateway (§3.1): POST
/// `body` to the offer's Oblivious HTTP relay as `message/ohttp-req`, then
/// `open` the answer.
#[wasm_bindgen]
pub struct OhttpRequest {
    body: Vec<u8>,
    key: core::ohttp::ResponseKey,
}

#[wasm_bindgen]
impl OhttpRequest {
    /// `op` is "put", "get" or "delete". Refuses `keys` whose hash is not
    /// `keys_hash`, an id of other than 16 bytes, and a frame other than
    /// 4096 bytes for a put or empty otherwise.
    #[wasm_bindgen(constructor)]
    pub fn new(keys: &[u8], keys_hash: &[u8], op: &str, id: &[u8], frame: &[u8]) -> Result<OhttpRequest, JsError> {
        let op = match op {
            "put" => core::ohttp::Op::Put,
            "get" => core::ohttp::Op::Get,
            "delete" => core::ohttp::Op::Delete,
            _ => return Err(JsError::new("Malformed(\"op must be put, get or delete\")")),
        };
        let (body, key) =
            core::ohttp::encapsulate(keys, &fixed(keys_hash, "keys_hash")?, op, &fixed(id, "mailbox id")?, frame)
                .map_err(err)?;
        Ok(OhttpRequest { body, key })
    }

    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }

    /// Opens the gateway's answer; refuses any other length or one that
    /// does not authenticate under this request's key.
    pub fn open(&self, response: &[u8]) -> Result<MailboxAnswer, JsError> {
        let (status, body) = self.key.open_mailbox(response).map_err(err)?;
        Ok(MailboxAnswer { status, body })
    }
}

/// True in a build that accepts http:// relay URLs (feature `dev-relay`);
/// a deployed page refuses to run on one.
#[wasm_bindgen(js_name = devRelay)]
pub fn dev_relay() -> bool {
    cfg!(feature = "dev-relay")
}
