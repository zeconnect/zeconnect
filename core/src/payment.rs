//! Payment request rules (docs/CONNECT.md §6.2). One implementation, run by
//! the app before sending and by the wallet before showing anything.

use zcash_address::unified::{self, Container, Receiver};
use zcash_address::{ConversionError, TryFromAddress, ZcashAddress};
use zcash_protocol::consensus::NetworkType;
use zcash_protocol::memo::{Memo, MemoBytes};
use zcash_protocol::value::Zatoshis;
use zip321::{Payment, TransactionRequest};

use crate::Error;
use crate::messages::{MAX_MONEY_ZAT, Network};

pub const MAX_URI_LEN: usize = 3800;
/// Longest payment label, in UTF-8 bytes (§6.2 rule 8).
pub const MAX_LABEL_LEN: usize = 96;

/// One payee as the app asks for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentSpec {
    pub address: String,
    pub amount_zat: u64,
    /// Who is paid, as the wallet's approval screen shows it (ZIP 321 `label`).
    pub label: Option<String>,
    /// Allows `address` to be transparent, which makes the payment public.
    /// Without it only an Orchard receiver is accepted (§6.2 rule 1).
    pub transparent: bool,
}

/// A payee that passed every rule: everything the request says of it that
/// the approval screen must show (§6.2 rule 13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedPayment {
    pub address: String,
    pub amount_zat: u64,
    pub label: Option<String>,
    /// The text the payee receives with the payment (ZIP 321 `memo`), up to
    /// 512 bytes. It may hold line feeds. None for no memo and an empty one.
    pub memo: Option<String>,
    /// The app's text for the payer (ZIP 321 `message`), sent to nobody.
    /// None for no message and an empty one.
    pub message: Option<String>,
    /// `address` is transparent: the approval screen says that the address
    /// and the amount are public (§6.2 rule 13).
    pub transparent: bool,
}

/// §6.2 rule 8: 1..=96 bytes of UTF-8, held to [`check_shown_name`].
pub fn check_label(label: &str) -> Result<(), Error> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(Error::Label("length"));
    }
    check_shown_name(label)
}

/// §6.2 rule 8's characters: no control character (Cc), no line or
/// paragraph separator, no bidi embedding, override or isolate, no
/// invisible character, and a variation selector only directly after one of
/// its bases. Bidi marks (U+061C, U+200E, U+200F) and U+200C and
/// U+200D (zero-width non-joiner and joiner) are allowed: right-to-left
/// text, scripts and emoji sequences need them.
pub fn check_shown_text(text: &str) -> Result<(), Error> {
    if barred(text) {
        return Err(Error::Label("control character"));
    }
    Ok(())
}

/// [`check_shown_text`], and not blank (§6.2 rule 8): a label, a name of the
/// offer or the hellos, and a ZIP 321 `message` that is not empty. An empty
/// text passes: its field's length rule decides it.
pub fn check_shown_name(text: &str) -> Result<(), Error> {
    check_shown_text(text)?;
    if !text.is_empty() && text.chars().all(blank) {
        return Err(Error::Label("blank"));
    }
    Ok(())
}

/// Whether `text` holds a character [`check_shown_text`] refuses.
fn barred(text: &str) -> bool {
    let mut before = None;
    text.chars().any(|c| {
        let base = before.replace(c);
        unshowable(c) || variation_selector(c) && !base.is_some_and(|b| varies(b, c))
    })
}

/// A character rule 8 bars wherever it stands. With [`variation_selector`]
/// these are the Default_Ignorable_Code_Point characters of Unicode 17.0 but
/// U+061C and U+200C..=U+200F, and Cc, U+2028, U+2029 and U+FFF9..=U+FFFB.
fn unshowable(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E00FF}'
                | '\u{E01F0}'..='\u{E0FFF}'
        )
}

fn variation_selector(c: char) -> bool {
    matches!(c, '\u{180B}'..='\u{180D}' | '\u{180F}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Whether `base` is one of the bases rule 8 lists for the variation
/// selector `selector`: Mongolian letters, ideographs, or what an emoji or
/// another standardized sequence begins with.
fn varies(base: char, selector: char) -> bool {
    match selector {
        '\u{180B}'..='\u{180F}' => matches!(base, '\u{1820}'..='\u{18AA}'),
        '\u{FE00}'..='\u{FE0F}' => {
            matches!(base, '#' | '*' | '0'..='9' | '\u{A9}' | '\u{AE}')
                || base >= '\u{1000}' && !blank(base) && !variation_selector(base)
        }
        _ => matches!(
            base,
            '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{FA0E}'..='\u{FA29}' | '\u{20000}'..='\u{3FFFF}'
        ),
    }
}

/// A character that draws nothing by itself (§6.2 rule 8): a space, the empty
/// Braille pattern, a bidi mark or a joiner.
fn blank(c: char) -> bool {
    matches!(
        c,
        ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{2800}' | '\u{3000}'
            | '\u{061C}' | '\u{200C}'..='\u{200F}'
    )
}

/// §6.2 rule 6: a memo is ZIP 302 text of [`check_shown_text`]'s characters
/// and U+000A, and not blank. Returns the text, or None for the "no memo"
/// encoding (0xF6, then zeros) and for an empty text.
fn check_memo(memo: &MemoBytes) -> Result<Option<String>, Error> {
    let text = match Memo::try_from(memo) {
        Ok(Memo::Empty) => return Ok(None),
        Ok(Memo::Text(t)) => String::from(t),
        Ok(Memo::Future(_) | Memo::Arbitrary(_)) | Err(_) => return Err(Error::Memo("not text")),
    };
    // a line feed is no base of a variation selector, so each line is held to
    // the rule by itself
    if text.split('\n').any(barred) {
        return Err(Error::Memo("control character"));
    }
    if text.is_empty() {
        return Ok(None);
    }
    if text.chars().all(|c| c == '\n' || blank(c)) {
        return Err(Error::Memo("blank"));
    }
    Ok(Some(text))
}

/// What rule 1 of §6.2 accepts: a Unified Address with an Orchard receiver
/// (typecode 0x03), or a P2PKH or P2SH address. Every other address kind is
/// unsupported. A Sapling address and a Unified Address whose only shielded
/// receiver is Sapling are refused: from NU8 no transaction may move value
/// into the Sapling pool from outside it (ZIP 219), so a payer holding
/// Orchard or Ironwood funds cannot pay one.
#[derive(PartialEq, Eq)]
enum Payable {
    Orchard,
    Transparent,
}

impl TryFromAddress for Payable {
    type Error = &'static str;

    fn try_from_transparent_p2pkh(_: NetworkType, _: [u8; 20]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Payable::Transparent)
    }

    fn try_from_transparent_p2sh(_: NetworkType, _: [u8; 20]) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Payable::Transparent)
    }

    fn try_from_unified(
        _: NetworkType,
        ua: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        if ua.items().iter().any(|r| matches!(r, Receiver::Orchard(_))) {
            Ok(Payable::Orchard)
        } else {
            Err(ConversionError::User("no Orchard receiver"))
        }
    }
}

fn network_type(n: Network) -> NetworkType {
    match n {
        Network::Main => NetworkType::Main,
        Network::Test => NetworkType::Test,
        Network::Regtest => NetworkType::Regtest,
    }
}

/// Rules 1, 2 and 7 of §6.2 for one payee: the address, and whether it is
/// transparent. A transparent one is refused as [`Error::NotShielded`] unless
/// `transparent` allows it. An Orchard receiver is paid only by a wallet that
/// declared `nu63`.
///
/// Whitespace around `addr` is ignored and an all-uppercase Unified Address is
/// its lowercase form (ZIP 316); [`ZcashAddress::encode`] of the result is the
/// address as it is sent and shown: a Unified Address in lowercase, with the
/// revision and prefix (`u`, `zu`, `tu`) it was given in.
pub fn check_payee(
    addr: &str,
    network: Network,
    nu63: bool,
    transparent: bool,
) -> Result<(ZcashAddress, bool), Error> {
    let parsed = ZcashAddress::try_from_encoded(addr).map_err(|_| Error::NotShielded)?;
    match parsed.clone().convert_if_network::<Payable>(network_type(network)) {
        Ok(Payable::Orchard) if nu63 => Ok((parsed, false)),
        Ok(Payable::Orchard) => Err(Error::OrchardNeedsNu63),
        Ok(Payable::Transparent) if transparent => Ok((parsed, true)),
        Ok(Payable::Transparent) => Err(Error::NotShielded),
        Err(ConversionError::IncorrectNetwork { .. }) => Err(Error::WrongNetwork),
        Err(_) => Err(Error::NotShielded),
    }
}

/// Refuses more payments than a wallet that declared `max_payments` takes
/// in one request (§6.1); 0 is no declared limit.
pub fn check_count(count: usize, max_payments: u16) -> Result<(), Error> {
    if max_payments != 0 && count > max_payments as usize {
        return Err(Error::TooManyPayments { max: max_payments });
    }
    Ok(())
}

/// The form §6.2 requires beyond what the ZIP 321 parser checks: every
/// `%` begins an escape of two hex digits (ZIP 321 grammar, RFC 3986
/// pct-encoded), the address before the query is ASCII letters and digits
/// only, every parameter of the query is non-empty and has `=`, and every
/// value percent-decodes to UTF-8.
fn check_uri_form(uri: &str) -> Result<(), Error> {
    let b = uri.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c == b'%' && !(i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit()) {
            return Err(Error::Malformed("ZIP 321 percent escape"));
        }
    }
    let (head, query) = uri.split_once('?').map_or((uri, None), |(h, q)| (h, Some(q)));
    if !head.strip_prefix("zcash:").is_some_and(|a| a.bytes().all(|c| c.is_ascii_alphanumeric())) {
        return Err(Error::Malformed("ZIP 321 address"));
    }
    if let Some(query) = query {
        for p in query.split('&') {
            let Some((_, v)) = p.split_once('=') else {
                return Err(Error::Malformed("ZIP 321 parameter without a value"));
            };
            let (v, mut out, mut i) = (v.as_bytes(), Vec::new(), 0);
            while i < v.len() {
                if v[i] == b'%' {
                    let hex = std::str::from_utf8(&v[i + 1..i + 3]).map_err(|_| Error::Malformed("ZIP 321 percent escape"))?;
                    out.push(u8::from_str_radix(hex, 16).map_err(|_| Error::Malformed("ZIP 321 percent escape"))?);
                    i += 3;
                } else {
                    out.push(v[i]);
                    i += 1;
                }
            }
            if std::str::from_utf8(&out).is_err() {
                return Err(Error::Malformed("ZIP 321 value not UTF-8"));
            }
        }
    }
    Ok(())
}

/// Parses a ZIP 321 URI and applies every rule of §6.2. `max_payments` is
/// the wallet's declared limit, 0 for none. Every parameter ZIP 321 defines
/// is returned or refused, as is a `req-` parameter; any other parameter is
/// ignored (ZIP 321, forward compatibility).
pub fn check_request(
    uri: &str,
    network: Network,
    max_zat: u64,
    multi_recipient: bool,
    nu63: bool,
    max_payments: u16,
) -> Result<Vec<CheckedPayment>, Error> {
    if uri.len() > MAX_URI_LEN {
        return Err(Error::TooLarge);
    }
    check_uri_form(uri)?;
    let req = TransactionRequest::from_uri(uri).map_err(|_| Error::Malformed("ZIP 321 URI"))?;
    let payments = req.payments();
    if payments.is_empty() {
        return Err(Error::Malformed("no payments"));
    }
    if payments.len() > 1 && !multi_recipient {
        return Err(Error::MultiRecipientUnsupported);
    }
    check_count(payments.len(), max_payments)?;
    let mut total: u64 = 0;
    let mut out = Vec::with_capacity(payments.len());
    for p in payments.values() {
        let address = p.recipient_address().encode();
        let (_, transparent) = check_payee(&address, network, nu63, true)?;
        let amount = p.amount().ok_or(Error::Amount("missing amount"))?.into_u64();
        if amount == 0 {
            return Err(Error::Amount("zero amount"));
        }
        let label = p.label().cloned();
        if let Some(l) = &label {
            check_label(l)?;
        }
        let message = p.message().filter(|m| !m.is_empty()).cloned();
        if let Some(m) = &message {
            check_shown_name(m)?;
        }
        let memo = p.memo().map(check_memo).transpose()?.flatten();
        total = total.checked_add(amount).ok_or(Error::Amount("total overflows"))?;
        out.push(CheckedPayment { address, amount_zat: amount, label, memo, message, transparent });
    }
    if total > max_zat || total > MAX_MONEY_ZAT {
        return Err(Error::Amount("total above limit"));
    }
    Ok(out)
}

/// Builds the ZIP 321 URI for `specs` and checks it with [`check_request`].
pub fn build_request(
    specs: &[PaymentSpec],
    network: Network,
    max_zat: u64,
    multi_recipient: bool,
    nu63: bool,
    max_payments: u16,
) -> Result<String, Error> {
    if specs.is_empty() {
        return Err(Error::Malformed("no payments"));
    }
    if specs.len() > 1 && !multi_recipient {
        return Err(Error::MultiRecipientUnsupported);
    }
    check_count(specs.len(), max_payments)?;
    let mut payments = Vec::with_capacity(specs.len());
    for s in specs {
        let (addr, _) = check_payee(&s.address, network, nu63, s.transparent)?;
        if s.amount_zat == 0 {
            return Err(Error::Amount("zero amount"));
        }
        let amount = Zatoshis::from_u64(s.amount_zat).map_err(|_| Error::Amount("above 21M ZEC"))?;
        if let Some(l) = &s.label {
            check_label(l)?;
        }
        let payment = Payment::new(addr, Some(amount), None, s.label.clone(), None, Vec::new())
            .map_err(|_| Error::Malformed("ZIP 321 payment"))?;
        payments.push(payment);
    }
    let uri = TransactionRequest::new(payments).map_err(|_| Error::Malformed("ZIP 321"))?.to_uri();
    check_request(&uri, network, max_zat, multi_recipient, nu63, max_payments)?;
    Ok(uri)
}

/// A plain `zcash:` URI for a wallet that is not paired (QR fallback).
/// Exactly one payee: today's wallets drop every payee after the first.
/// The scanning wallet declares no capabilities, so rule 7 does not apply:
/// ZIP 326 binds that wallet directly.
pub fn single_payee_uri(spec: &PaymentSpec, network: Network) -> Result<String, Error> {
    build_request(std::slice::from_ref(spec), network, MAX_MONEY_ZAT, false, true, 0)
}
