//! The app side of zeconnect (docs/CONNECT.md) for a web page, through
//! wasm-bindgen: pairing (§2, §4), payment requests and their results
//! (§6.2, §6.3), request status queries (§6.4), end times and withdrawal
//! (§6.7), rekey (§5.3) and revoke (§5.4), the access modules of docs/ACCESS.md (address, sign-in,
//! history; view-only pairing), and the Oblivious HTTP sealing of
//! mailbox operations (§3.1). The wallet side is not here.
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
    /// The wallet takes `requestAccess` (ACCESS §1).
    pub access: bool,
    /// The wallet pairs a page that asks for no payments (ACCESS §3).
    #[wasm_bindgen(js_name = viewOnly)]
    pub view_only: bool,
    /// The wallet confirms the pairing with a frame of its own, takes an end
    /// time with each request and its withdrawal, and answers "waiting" for
    /// one it has not decided (§6.7).
    pub lifecycle: bool,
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
    /// largest total one request may ask for; 0 asks for a view-only
    /// pairing (ACCESS §3), which a wallet without `viewOnly` does not
    /// complete (`onMsg1` throws `AccessUnsupported`).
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
            access: h.access(),
            view_only: h.view_only(),
            lifecycle: h.lifecycle(),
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

/// One payee of a request (§6.2): an address, an amount in zatoshi, and an
/// optional label for the wallet's approval screen. The address is a Unified
/// Address with an Orchard receiver or, when `transparent` is true, also a
/// transparent address, whose payment is public on the chain.
#[wasm_bindgen]
pub struct Payee {
    inner: core::payment::PaymentSpec,
}

#[wasm_bindgen]
impl Payee {
    #[wasm_bindgen(constructor)]
    pub fn new(address: String, amount_zat: u64, label: Option<String>, transparent: Option<bool>) -> Payee {
        let transparent = transparent.unwrap_or(false);
        Payee { inner: core::payment::PaymentSpec { address, amount_zat, label, transparent } }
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
///   expired, unknown, waiting), `txid`, `height` (above zero for mined);
/// - "pairingConfirmed": the wallet's first frame, sent once the person
///   confirmed the pairing there (§6.7);
/// - "rekeyed": `epoch`, and `reply` when there is a frame to PUT;
/// - "revokeBehind": the wallet revoked, and frames it sent before may be
///   unread (§5.4). The session is unchanged and the Revoke unread: read every id in `current` and `stored` of
///   `pollLists(65n)`, again after a round in which another frame opened,
///   then call `acceptRevoke`. Every send is refused from here on;
/// - "revoked", "ignored";
/// - "accessGrant": `requestId` (all zero for a withdrawal, ACCESS §2.3),
///   `modules` (granted), `supported`, `since` (fullHistory's start, else 0);
/// - "address": `queryId`, `address`;
/// - "signInPending": `queryId`, more parts to come;
/// - "signIn": `queryId`, `status` (signed, declined,
///   noAcceptedAlgorithm), and when signed `alg`, `publicKey`,
///   `signature`, already verified against the request;
/// - "history": `queryId`, `read`, `since`, `next` (0 on the last page),
///   `entries`, newest first;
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
    pub modules: Option<u32>,
    pub supported: Option<u32>,
    pub since: Option<u64>,
    pub address: Option<String>,
    pub alg: Option<u16>,
    #[wasm_bindgen(js_name = publicKey)]
    pub public_key: Option<Vec<u8>>,
    pub signature: Option<Vec<u8>>,
    pub read: Option<bool>,
    pub next: Option<u64>,
    pub entries: Option<Vec<HistoryEntry>>,
}

/// One transaction of the account (ACCESS §6): `state` mined, waiting or
/// expired; `height` above zero exactly when mined; `time` Unix seconds;
/// amounts in zatoshi.
#[wasm_bindgen(getter_with_clone)]
#[derive(Clone)]
pub struct HistoryEntry {
    pub txid: Vec<u8>,
    pub state: String,
    pub height: u32,
    pub time: u64,
    #[wasm_bindgen(js_name = inZat)]
    pub in_zat: u64,
    #[wasm_bindgen(js_name = outZat)]
    pub out_zat: u64,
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
            modules: None,
            supported: None,
            since: None,
            address: None,
            alg: None,
            public_key: None,
            signature: None,
            read: None,
            next: None,
            entries: None,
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
        S::Waiting => "waiting",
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
            E::PairingConfirmed => Event::kind("pairingConfirmed"),
            E::RevokeBehind => Event::kind("revokeBehind"),
            E::Revoked => Event::kind("revoked"),
            E::Ignored => Event::kind("ignored"),
            E::SwapPaymentResult(_) => Event::kind("swapPaymentResult"),
            E::TxStatus(_) => Event::kind("txStatus"),
            // Wallet-side events: an app session refuses their frames.
            E::PaymentRequest { .. } => Event::kind("paymentRequest"),
            E::SwapPaymentRequest(_) => Event::kind("swapPaymentRequest"),
            E::RequestWithdrawn { .. } => Event::kind("requestWithdrawn"),
            E::RequestStatusQuery(_) => Event::kind("requestStatusQuery"),
            E::TxStatusQuery(_) => Event::kind("txStatusQuery"),
            E::AccessGrant(g) => Event {
                request_id: Some(g.request_id.to_vec()),
                modules: Some(g.granted.bits()),
                supported: Some(g.supported.bits()),
                since: Some(g.since),
                ..Event::kind("accessGrant")
            },
            E::Address(a) => {
                Event { query_id: Some(a.query_id.to_vec()), address: Some(a.address), ..Event::kind("address") }
            }
            E::SignInPending { query_id } => Event { query_id: Some(query_id.to_vec()), ..Event::kind("signInPending") },
            E::SignIn { query_id, outcome } => {
                use core::access::SignInOutcome as O;
                let base = Event { query_id: Some(query_id.to_vec()), ..Event::kind("signIn") };
                match outcome {
                    O::Signed { alg, public_key, signature } => Event {
                        status: Some("signed".into()),
                        alg: Some(alg.id()),
                        public_key: Some(public_key),
                        signature: Some(signature),
                        ..base
                    },
                    O::Declined => Event { status: Some("declined".into()), ..base },
                    O::NoAcceptedAlgorithm => Event { status: Some("noAcceptedAlgorithm".into()), ..base },
                }
            }
            E::History(a) => {
                use core::access::HistoryState as S;
                let entries = a
                    .entries
                    .into_iter()
                    .map(|e| HistoryEntry {
                        txid: e.txid.to_vec(),
                        state: match e.state {
                            S::Mined => "mined",
                            S::Waiting => "waiting",
                            S::Expired => "expired",
                        }
                        .into(),
                        height: e.height,
                        time: e.time,
                        in_zat: e.in_zat,
                        out_zat: e.out_zat,
                    })
                    .collect();
                Event {
                    query_id: Some(a.query_id.to_vec()),
                    read: Some(a.read),
                    since: Some(a.since),
                    next: Some(a.next),
                    entries: Some(entries),
                    ..Event::kind("history")
                }
            }
            E::AccessRequest(_) => Event::kind("accessRequest"),
            E::AddressQuery(_) => Event::kind("addressQuery"),
            E::SignInRequest(_) => Event::kind("signInRequest"),
            E::HistoryQuery { .. } => Event::kind("historyQuery"),
        }
    }
}

/// Mailbox ids to GET, by how often each is worth a read (§5.2).
#[wasm_bindgen(getter_with_clone)]
pub struct PollIds {
    /// The next ids of the current epoch, in the order the wallet uses them.
    pub current: Vec<Uint8Array>,
    /// The same of the previous epoch, empty when none is kept. Read before
    /// `current`: a rekey opened in the current epoch ends the previous one.
    pub previous: Vec<Uint8Array>,
    /// Ids of keys stored for skipped frames, worth a read once a minute.
    pub stored: Vec<Uint8Array>,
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

    /// The ids of `pollIds`, by kind.
    #[wasm_bindgen(js_name = pollLists)]
    pub fn poll_lists(&self, window: u64) -> PollIds {
        let bytes = |ids: Vec<[u8; 16]>| ids.iter().map(|id| Uint8Array::from(&id[..])).collect();
        let core::session::PollIds { current, previous, stored } = self.inner.poll_lists(window);
        PollIds { current: bytes(current), previous: bytes(previous), stored: bytes(stored) }
    }

    /// Opens a frame fetched from mailbox `id` (16 bytes).
    pub fn receive(&mut self, id: &[u8], frame: &[u8]) -> Result<Event, JsError> {
        let id = fixed::<16>(id, "mailbox id")?;
        Ok(self.inner.receive(&id, frame, &mut OsEntropy).map_err(err)?.into())
    }

    /// True when the wallet declared `lifecycle` (§6.7).
    pub fn lifecycle(&self) -> bool {
        self.inner.wallet_hello().lifecycle()
    }

    /// True once a frame from the wallet has opened in this session, which
    /// shows that the person confirmed the pairing there (§6.7). Read from
    /// the saved session. False once revoked.
    #[wasm_bindgen(js_name = walletConfirmed)]
    pub fn wallet_confirmed(&self) -> bool {
        self.inner.wallet_confirmed()
    }

    /// One request paying every payee in one transaction (§6.2). `expires`,
    /// Unix seconds at most 14 days ahead, is given exactly to a wallet that
    /// declared `lifecycle`: it does not begin to sign the request after it.
    /// Such a wallet is sent a request only once `walletConfirmed()` is true;
    /// that is the page's to hold to, and is not checked here (§6.7).
    #[wasm_bindgen(js_name = requestPayment)]
    pub fn request_payment(&mut self, payees: Vec<Payee>, expires: Option<u64>) -> Result<Sent, JsError> {
        let specs: Vec<_> = payees.into_iter().map(|p| p.inner).collect();
        let (id, out) = self.inner.request_payment(&specs, expires.unwrap_or(0), &mut OsEntropy).map_err(err)?;
        Ok(Sent { id: id.to_vec(), outgoing: out.into() })
    }

    /// Takes back a request that has no result yet (§6.7); only when the
    /// wallet declared `lifecycle`. The request stays pending until its result
    /// or a status answer: "broadcast" for a withdrawn request means it was
    /// paid.
    #[wasm_bindgen(js_name = withdrawRequest)]
    pub fn withdraw_request(&mut self, request_id: &[u8]) -> Result<Outgoing, JsError> {
        Ok(self.inner.withdraw_request(&fixed(request_id, "request id")?).map_err(err)?.into())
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

    /// True for a view-only session (ACCESS §3): no payment request crosses it.
    #[wasm_bindgen(js_name = viewOnly)]
    pub fn view_only(&self) -> bool {
        self.inner.is_view_only()
    }

    /// The modules the session holds, as registry bits (ACCESS §2.1: 1
    /// address, 2 signIn, 4 appHistory, 16 fullHistory).
    #[wasm_bindgen(js_name = grantedModules)]
    pub fn granted_modules(&self) -> u32 {
        self.inner.granted_modules().bits()
    }

    /// Every module the wallet implements, from its latest grant.
    #[wasm_bindgen(js_name = supportedModules)]
    pub fn supported_modules(&self) -> u32 {
        self.inner.supported_modules().bits()
    }

    /// Asks for `modules` (ACCESS §2); 0 asks for nothing and learns what
    /// the wallet supports. Only to a wallet that declared `access`.
    #[wasm_bindgen(js_name = requestAccess)]
    pub fn request_access(&mut self, modules: u32) -> Result<Sent, JsError> {
        let m = core::access::Modules::from_bits(modules);
        let (id, out) = self.inner.request_access(m, &mut OsEntropy).map_err(err)?;
        Ok(Sent { id: id.to_vec(), outgoing: out.into() })
    }

    /// Asks for the session's own address (ACCESS §4): a Unified Address with
    /// an Orchard receiver and no transparent one.
    #[wasm_bindgen(js_name = queryAddress)]
    pub fn query_address(&mut self) -> Result<Sent, JsError> {
        let (id, out) = self.inner.query_address(&mut OsEntropy).map_err(err)?;
        Ok(Sent { id: id.to_vec(), outgoing: out.into() })
    }

    /// Asks for a sign-in to `origin` (ACCESS §5): `nonce` (32 bytes) from
    /// the verifying server, valid `issued_at..=expires` (at most 24 h),
    /// `algs` the accepted algorithm ids, preferred first (1 ML-DSA-44,
    /// 2 ML-DSA-65, 3 ML-DSA-87).
    #[wasm_bindgen(js_name = requestSignIn)]
    pub fn request_sign_in(
        &mut self,
        origin: String,
        nonce: &[u8],
        issued_at: u64,
        expires: u64,
        algs: Vec<u16>,
    ) -> Result<Sent, JsError> {
        let nonce = fixed(nonce, "nonce")?;
        let (id, out) =
            self.inner.request_sign_in(&origin, nonce, issued_at, expires, &algs, &mut OsEntropy).map_err(err)?;
        Ok(Sent { id: id.to_vec(), outgoing: out.into() })
    }

    /// Asks for a page of history (ACCESS §6, §7); `cursor` 0 for the newest.
    #[wasm_bindgen(js_name = queryHistory)]
    pub fn query_history(&mut self, cursor: u64) -> Result<Sent, JsError> {
        let (id, out) = self.inner.query_history(cursor, &mut OsEntropy).map_err(err)?;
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

    /// A Revoke to PUT; the session keys are deleted (§5.4). A pending
    /// request loses its answer: withdraw it and wait first, or tell the
    /// person.
    pub fn revoke(&mut self) -> Result<Outgoing, JsError> {
        Ok(self.inner.revoke().map_err(err)?.into())
    }

    /// True once either side's Revoke ended the session (§5.4).
    #[wasm_bindgen(js_name = isRevoked)]
    pub fn is_revoked(&self) -> bool {
        self.inner.is_revoked()
    }

    /// Deletes the session keys after "revokeBehind", once the frames
    /// behind it are read (§5.4). Refused unless that event was returned
    /// since the session was made or restored.
    #[wasm_bindgen(js_name = acceptRevoke)]
    pub fn accept_revoke(&mut self) -> Result<(), JsError> {
        self.inner.accept_revoke().map_err(err)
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
