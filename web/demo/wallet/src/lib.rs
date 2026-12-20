//! The wallet side of zeconnect (docs/CONNECT.md) for the demo page: it
//! pairs (§4) and receives payment requests (§6.2), and answers each with
//! a payment result (§6.3). It holds no keys and no funds, so it builds no
//! transaction: an approval is answered `notBuilt` with the reason
//! [`DEMO_REASON`], a refusal `declined`.
//!
//! No I/O: the page fetches through `js/mailbox.js` of `@zeconnect/web`.
//! The clock is the page's, as Unix seconds (`BigInt`).

use js_sys::Uint8Array;
use qrcode::QrCode;
use qrcode::render::svg;
use wasm_bindgen::prelude::*;
use zcash_address::{ToAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zeconnect as core;
use zeconnect::crypto::OsEntropy;
use zeconnect::messages::{Network, PaymentResult, ResultStatus, WalletHello};

/// The reason sent with an approved request's result.
pub const DEMO_REASON: &str = "approved in a demo wallet, which holds no funds";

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
    /// declares `wallet_name`, testnet, and payments to several recipients
    /// in one transaction, Orchard receivers included (§6.1).
    #[wasm_bindgen(constructor)]
    pub fn new(offer_text: &str, now: u64, wallet_name: String) -> Result<WalletPairing, JsError> {
        use core::messages::{CAP_MULTI_RECIPIENT, CAP_NU63};
        let hello = WalletHello {
            wallet_name,
            network: Network::Test,
            caps: CAP_MULTI_RECIPIENT | CAP_NU63,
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
        self.session
            .take()
            .map(|inner| WalletSession { inner })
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
/// `payments`), "rekeyed" (`reply` when there is a frame to PUT),
/// "revoked", "ignored", or "other" for a message this wallet does not take.
#[wasm_bindgen(getter_with_clone)]
pub struct WalletEvent {
    pub kind: String,
    #[wasm_bindgen(js_name = requestId)]
    pub request_id: Option<Vec<u8>>,
    pub payments: Option<Vec<Payment>>,
    pub reply: Option<Outgoing>,
}

impl WalletEvent {
    fn kind(kind: &str) -> Self {
        Self { kind: kind.to_owned(), request_id: None, payments: None, reply: None }
    }
}

/// A paired session, wallet side.
#[wasm_bindgen]
pub struct WalletSession {
    inner: core::session::Session,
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

    /// The request code (§6.2.1) the app also shows for `request_id`.
    #[wasm_bindgen(js_name = requestCode)]
    pub fn request_code(&self, request_id: &[u8]) -> Result<String, JsError> {
        self.inner.request_code(&fixed(request_id, "request id")?).map_err(err)
    }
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
