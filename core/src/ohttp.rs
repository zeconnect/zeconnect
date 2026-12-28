//! Oblivious HTTP binding of the mailbox (docs/CONNECT.md §3.1).
//!
//! RFC 9458 encapsulation with HPKE from hpke-rs over libcrux. The suite is
//! fixed: KEM X-Wing (0x647a), KDF HKDF-SHA256 (0x0001), AEAD
//! ChaCha20-Poly1305 (0x0003). The inner message is a known-length binary
//! HTTP message (RFC 9292) padded with zero bytes to `PLAIN_LEN`, so every
//! encapsulated request is `ENC_REQUEST_LEN` bytes and every encapsulated
//! response `ENC_RESPONSE_LEN` bytes, whatever the operation or answer.

use std::io::Cursor;

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm, TwoStageKdfAlgorithm};
use hpke_rs::libcrux::HpkeLibcrux;

/// hpke-rs over libcrux with its default generator.
type Lc = HpkeLibcrux;
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::HpkeCrypto;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::Reader;
use crate::crypto::{sha256, Entropy, FRAME_LEN};
use crate::Error;

pub const KEM_ID: u16 = 0x647a;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0003;
/// X-Wing public key and encapsulation lengths (Npk, Nenc).
pub const NPK: usize = 1216;
pub const NENC: usize = 1120;
/// max(Nn, Nk) for ChaCha20-Poly1305: max(12, 32).
pub const RESPONSE_NONCE_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// Every binary HTTP message inside an encapsulation, padded to this length.
/// The longest is a PUT: 1 + 4 + 6 + 1 + 36 + 1 + (2 + 4096) + 1 = 4148.
pub const PLAIN_LEN: usize = 4160;
/// `hdr (7) || enc (1120) || PLAIN_LEN + tag (16)`.
pub const ENC_REQUEST_LEN: usize = 7 + NENC + PLAIN_LEN + TAG_LEN;
/// `response_nonce (32) || PLAIN_LEN + tag (16)`.
pub const ENC_RESPONSE_LEN: usize = RESPONSE_NONCE_LEN + PLAIN_LEN + TAG_LEN;
/// The gateway's key configuration is served at this path of the directory
/// (RFC 9540 §5), which also takes the encapsulated requests the relay forwards.
pub const GATEWAY_PATH: &str = "/.well-known/ohttp-gateway";
/// Longest `application/ohttp-keys` body a client reads.
pub const MAX_KEYS_LEN: usize = 8192;

const REQUEST_LABEL: &[u8] = b"message/bhttp request";
const RESPONSE_LABEL: &[u8] = b"message/bhttp response";

/// `H("zeconnect/v1/ohttp-keys" || keys)` over the whole
/// `application/ohttp-keys` body; the offer carries it (§2).
pub fn keys_hash(keys: &[u8]) -> [u8; 32] {
    sha256(&[b"zeconnect/v1/ohttp-keys", keys])
}

/// One HPKE suite. The mailbox uses only [`Suite::MAILBOX`]; others exist
/// for the RFC 9458 Appendix A vector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    pub kem: u16,
    pub kdf: u16,
    pub aead: u16,
}

impl Suite {
    pub const MAILBOX: Suite = Suite { kem: KEM_ID, kdf: KDF_ID, aead: AEAD_ID };

    fn algs(self) -> Result<(KemAlgorithm, KdfAlgorithm, AeadAlgorithm), Error> {
        let kem = KemAlgorithm::try_from(self.kem).map_err(|_| Error::Malformed("ohttp kem"))?;
        let kdf = KdfAlgorithm::try_from(self.kdf).map_err(|_| Error::Malformed("ohttp kdf"))?;
        let aead = AeadAlgorithm::try_from(self.aead).map_err(|_| Error::Malformed("ohttp aead"))?;
        Ok((kem, kdf, aead))
    }

    fn hpke(self) -> Result<Hpke<Lc>, Error> {
        let (kem, kdf, aead) = self.algs()?;
        Hpke::try_new(Mode::Base, kem, kdf, aead).map_err(|_| Error::Crypto)
    }

    fn header(self, key_id: u8) -> [u8; 7] {
        let mut h = [0u8; 7];
        h[0] = key_id;
        h[1..3].copy_from_slice(&self.kem.to_be_bytes());
        h[3..5].copy_from_slice(&self.kdf.to_be_bytes());
        h[5..7].copy_from_slice(&self.aead.to_be_bytes());
        h
    }

    fn info(self, key_id: u8) -> Vec<u8> {
        [REQUEST_LABEL, &[0], &self.header(key_id)].concat()
    }

    fn nenc(self) -> Result<usize, Error> {
        match self.kem {
            KEM_ID => Ok(NENC),
            0x0020 => Ok(32),
            _ => Err(Error::Malformed("ohttp kem")),
        }
    }
}

/// A gateway key the client accepts: key id and X-Wing public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyConfig {
    pub key_id: u8,
    pub pk: Vec<u8>,
}

/// Reads an `application/ohttp-keys` body (RFC 9458 §3.2) and returns the
/// first configuration with KEM 0x647a that offers (0x0001, 0x0003). A
/// body with any encoding error is refused whole (§3.2: clients MUST
/// discard incorrectly encoded collections), as is one with no such entry.
pub fn parse_keys(body: &[u8]) -> Result<KeyConfig, Error> {
    if body.is_empty() || body.len() > MAX_KEYS_LEN {
        return Err(Error::Malformed("ohttp keys length"));
    }
    let mut r = Reader::new(body);
    let mut found = None;
    let mut rest = body.len();
    while rest > 0 {
        let len = r.u16()? as usize;
        let cfg = r.take(len)?;
        rest = rest.checked_sub(2 + len).ok_or(Error::Malformed("ohttp keys"))?;
        let mut c = Reader::new(cfg);
        let key_id = c.u8()?;
        let kem = c.u16()?;
        let npk = match kem {
            KEM_ID => NPK,
            0x0020 => 32,
            0x0010 => 65,
            0x0011 => 97,
            0x0012 => 133,
            0x0021 => 56,
            _ => return Err(Error::Malformed("ohttp keys kem")),
        };
        let pk = c.take(npk)?;
        let sym_len = c.u16()? as usize;
        if sym_len < 4 || !sym_len.is_multiple_of(4) {
            return Err(Error::Malformed("ohttp keys algorithms"));
        }
        let mut ours = false;
        for _ in 0..sym_len / 4 {
            let (kdf, aead) = (c.u16()?, c.u16()?);
            ours |= kdf == KDF_ID && aead == AEAD_ID;
        }
        c.finish()?;
        if found.is_none() && kem == KEM_ID && ours {
            found = Some(KeyConfig { key_id, pk: pk.to_vec() });
        }
    }
    r.finish()?;
    found.ok_or(Error::Malformed("ohttp keys: no X-Wing configuration"))
}

/// What the client keeps to open the answer: the exported secret and `enc`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ResponseKey {
    suite_aead: u16,
    secret: Vec<u8>,
    enc: Vec<u8>,
}

fn aead_lens(aead: u16) -> Result<(usize, usize), Error> {
    // (Nk, Nn)
    match aead {
        0x0001 => Ok((16, 12)),
        0x0003 => Ok((32, 12)),
        _ => Err(Error::Malformed("ohttp aead")),
    }
}

fn response_keys(aead: u16, secret: &[u8], enc: &[u8], nonce: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    let (nk, nn) = aead_lens(aead)?;
    let salt = [enc, nonce].concat();
    let prk = Zeroizing::new(
        <Lc as HpkeCrypto>::kdf_extract(TwoStageKdfAlgorithm::HkdfSha256, &salt, secret).map_err(|_| Error::Crypto)?,
    );
    let key = Zeroizing::new(
        <Lc as HpkeCrypto>::kdf_expand(TwoStageKdfAlgorithm::HkdfSha256, &prk, b"key", nk).map_err(|_| Error::Crypto)?,
    );
    let n = <Lc as HpkeCrypto>::kdf_expand(TwoStageKdfAlgorithm::HkdfSha256, &prk, b"nonce", nn).map_err(|_| Error::Crypto)?;
    Ok((key, n))
}

fn aead_alg(aead: u16) -> Result<AeadAlgorithm, Error> {
    AeadAlgorithm::try_from(aead).map_err(|_| Error::Malformed("ohttp aead"))
}

/// RFC 9458 §4.3, client side: `hdr || enc || Seal(request)`.
pub fn seal_request(suite: Suite, cfg: &KeyConfig, request: &[u8]) -> Result<(Vec<u8>, ResponseKey), Error> {
    let mut hpke = suite.hpke()?;
    let pk = HpkePublicKey::new(cfg.pk.clone());
    let (enc, mut ctx) =
        hpke.setup_sender(&pk, &suite.info(cfg.key_id), None, None, None).map_err(|_| Error::BadKey)?;
    let ct = ctx.seal(&[], request).map_err(|_| Error::Crypto)?;
    let (nk, nn) = aead_lens(suite.aead)?;
    let secret = ctx.export(RESPONSE_LABEL, nk.max(nn)).map_err(|_| Error::Crypto)?;
    let out = [&suite.header(cfg.key_id)[..], &enc, &ct].concat();
    Ok((out, ResponseKey { suite_aead: suite.aead, secret, enc }))
}

impl ResponseKey {
    /// RFC 9458 §4.4, client side: opens `response_nonce || ct`.
    pub fn open(&self, enc_response: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (nk, nn) = aead_lens(self.suite_aead)?;
        let n = nk.max(nn);
        if enc_response.len() < n + TAG_LEN {
            return Err(Error::Malformed("ohttp response length"));
        }
        let (nonce, ct) = enc_response.split_at(n);
        let (key, aead_nonce) = response_keys(self.suite_aead, &self.secret, &self.enc, nonce)?;
        <Lc as HpkeCrypto>::aead_open(aead_alg(self.suite_aead)?, &key, &aead_nonce, &[], ct)
            .map(Zeroizing::new)
            .map_err(|_| Error::Crypto)
    }
}

/// What the gateway keeps to seal the answer.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ResponseSealer {
    suite_aead: u16,
    secret: Vec<u8>,
    enc: Vec<u8>,
}

impl ResponseSealer {
    /// RFC 9458 §4.4, gateway side, with a caller-chosen `response_nonce`.
    pub fn seal_with_nonce(&self, nonce: &[u8], response: &[u8]) -> Result<Vec<u8>, Error> {
        let (nk, nn) = aead_lens(self.suite_aead)?;
        if nonce.len() != nk.max(nn) {
            return Err(Error::Malformed("ohttp response nonce"));
        }
        let (key, aead_nonce) = response_keys(self.suite_aead, &self.secret, &self.enc, nonce)?;
        let ct = <Lc as HpkeCrypto>::aead_seal(aead_alg(self.suite_aead)?, &key, &aead_nonce, &[], response)
            .map_err(|_| Error::Crypto)?;
        Ok([nonce, &ct].concat())
    }

    pub fn seal(&self, response: &[u8], entropy: &mut impl Entropy) -> Result<Vec<u8>, Error> {
        let (nk, nn) = aead_lens(self.suite_aead)?;
        let mut nonce = vec![0u8; nk.max(nn)];
        entropy.fill(&mut nonce);
        self.seal_with_nonce(&nonce, response)
    }
}

/// RFC 9458 §4.3, gateway side. Refuses a key id, KEM, KDF or AEAD other
/// than the gateway's.
pub fn open_request(
    suite: Suite,
    key_id: u8,
    sk: &HpkePrivateKey,
    enc_request: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, ResponseSealer), Error> {
    let mut r = Reader::new(enc_request);
    let got_id = r.u8()?;
    let got = Suite { kem: r.u16()?, kdf: r.u16()?, aead: r.u16()? };
    if got_id != key_id || got != suite {
        return Err(Error::BadKey);
    }
    let enc = r.take(suite.nenc()?)?.to_vec();
    let ct = &enc_request[7 + enc.len()..];
    let hpke = suite.hpke()?;
    let mut ctx = hpke.setup_receiver(&enc, sk, &suite.info(key_id), None, None, None).map_err(|_| Error::Crypto)?;
    let pt = ctx.open(&[], ct).map(Zeroizing::new).map_err(|_| Error::Crypto)?;
    let (nk, nn) = aead_lens(suite.aead)?;
    let secret = ctx.export(RESPONSE_LABEL, nk.max(nn)).map_err(|_| Error::Crypto)?;
    Ok((pt, ResponseSealer { suite_aead: suite.aead, secret, enc }))
}

/// A mailbox operation (§3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Put,
    Get,
    Delete,
}

impl Op {
    fn method(self) -> &'static [u8] {
        match self {
            Op::Put => b"PUT",
            Op::Get => b"GET",
            Op::Delete => b"DELETE",
        }
    }
}

/// A mailbox request as the gateway reads it.
#[derive(Debug, PartialEq, Eq)]
pub struct MailboxRequest {
    pub op: Op,
    pub id: [u8; 16],
    /// `FRAME_LEN` bytes for a PUT, empty otherwise.
    pub frame: Vec<u8>,
}

fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn pad(mut m: Vec<u8>) -> Result<Vec<u8>, Error> {
    if m.len() > PLAIN_LEN {
        return Err(Error::TooLarge);
    }
    m.resize(PLAIN_LEN, 0);
    Ok(m)
}

/// Reads one known-length binary HTTP message from a `PLAIN_LEN` buffer
/// whose remaining bytes are all zero (RFC 9292 §3.8).
fn read_padded(b: &[u8]) -> Result<bhttp::Message, Error> {
    if b.len() != PLAIN_LEN {
        return Err(Error::Malformed("ohttp message length"));
    }
    let mut cur = Cursor::new(b);
    let m = bhttp::Message::read_bhttp::<_, Cursor<&[u8]>>(&mut cur).map_err(|_| Error::Malformed("bhttp"))?;
    let used = cur.position() as usize;
    if b[used..].iter().any(|&x| x != 0) {
        return Err(Error::Malformed("bhttp padding"));
    }
    // Known-length framing only: indicator 0 (request) or 1 (response).
    if b[0] > 1 {
        return Err(Error::Malformed("bhttp framing"));
    }
    Ok(m)
}

/// The binary HTTP request for `op` on `id`, padded to `PLAIN_LEN`.
pub fn encode_request(op: Op, id: &[u8; 16], frame: &[u8]) -> Result<Vec<u8>, Error> {
    let want = if op == Op::Put { FRAME_LEN } else { 0 };
    if frame.len() != want {
        return Err(Error::Malformed("mailbox frame length"));
    }
    let path = format!("/m/{}", hex16(id));
    let mut m = bhttp::Message::request(op.method().to_vec(), b"https".to_vec(), Vec::new(), path.into_bytes());
    m.write_content(frame);
    let mut out = Vec::with_capacity(PLAIN_LEN);
    m.write_bhttp(bhttp::Mode::KnownLength, &mut out).map_err(|_| Error::Malformed("bhttp"))?;
    pad(out)
}

/// Inverse of [`encode_request`]: method PUT, GET or DELETE; scheme https;
/// empty authority (the crate reads it as `None`); path `/m/` and 32 lowercase hex digits; no header or
/// trailer field; content of `FRAME_LEN` bytes for a PUT and none otherwise.
pub fn decode_request(b: &[u8]) -> Result<MailboxRequest, Error> {
    const BAD: Error = Error::Malformed("mailbox request");
    let m = read_padded(b)?;
    let c = m.control();
    let op = match c.method().ok_or(BAD)? {
        b"PUT" => Op::Put,
        b"GET" => Op::Get,
        b"DELETE" => Op::Delete,
        _ => return Err(BAD),
    };
    if c.scheme() != Some(b"https") || c.authority().is_some() {
        return Err(BAD);
    }
    let path = core::str::from_utf8(c.path().ok_or(BAD)?).map_err(|_| BAD)?;
    let hex = path.strip_prefix("/m/").ok_or(BAD)?;
    if hex.len() != 32 || !hex.bytes().all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)) {
        return Err(BAD);
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| BAD)?;
    }
    if !m.header().is_empty() || !m.trailer().is_empty() || !m.informational().is_empty() {
        return Err(BAD);
    }
    let want = if op == Op::Put { FRAME_LEN } else { 0 };
    if m.content().len() != want {
        return Err(BAD);
    }
    Ok(MailboxRequest { op, id, frame: m.content().to_vec() })
}

/// The binary HTTP response: status 200..=599, no field, `body` as content.
pub fn encode_response(status: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
    if body.len() > FRAME_LEN {
        return Err(Error::TooLarge);
    }
    let code = bhttp::StatusCode::try_from(status).map_err(|_| Error::Malformed("status"))?;
    if code.informational() {
        return Err(Error::Malformed("status"));
    }
    let mut m = bhttp::Message::response(code);
    m.write_content(body);
    let mut out = Vec::with_capacity(PLAIN_LEN);
    m.write_bhttp(bhttp::Mode::KnownLength, &mut out).map_err(|_| Error::Malformed("bhttp"))?;
    pad(out)
}

/// Inverse of [`encode_response`]: a final status, no field, no
/// informational response, content of at most `FRAME_LEN` bytes.
pub fn decode_response(b: &[u8]) -> Result<(u16, Vec<u8>), Error> {
    const BAD: Error = Error::Malformed("mailbox response");
    let m = read_padded(b)?;
    let status = m.control().status().ok_or(BAD)?.code();
    if !m.header().is_empty() || !m.trailer().is_empty() || !m.informational().is_empty() {
        return Err(BAD);
    }
    if m.content().len() > FRAME_LEN {
        return Err(BAD);
    }
    Ok((status, m.content().to_vec()))
}

/// Client: checks `keys` against the offer's `keys_hash`, then
/// encapsulates `op` on `id`. Returns `ENC_REQUEST_LEN` bytes to POST to
/// the relay as `message/ohttp-req`, and the key to open the answer.
pub fn encapsulate(
    keys: &[u8],
    keys_hash_expected: &[u8; 32],
    op: Op,
    id: &[u8; 16],
    frame: &[u8],
) -> Result<(Vec<u8>, ResponseKey), Error> {
    if keys_hash(keys) != *keys_hash_expected {
        return Err(Error::Malformed("ohttp keys do not match the offer"));
    }
    let cfg = parse_keys(keys)?;
    let plain = Zeroizing::new(encode_request(op, id, frame)?);
    let (out, key) = seal_request(Suite::MAILBOX, &cfg, &plain)?;
    debug_assert_eq!(out.len(), ENC_REQUEST_LEN);
    Ok((out, key))
}

impl ResponseKey {
    /// Client: opens an `ENC_RESPONSE_LEN` answer into status and body.
    pub fn open_mailbox(&self, enc_response: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        if enc_response.len() != ENC_RESPONSE_LEN {
            return Err(Error::Malformed("ohttp response length"));
        }
        decode_response(&self.open(enc_response)?)
    }
}

/// The directory's gateway key. The 32-byte seed is the X-Wing private key
/// (draft-connolly-cfrg-xwing-kem-11 §5.2); the public key is derived from it.
/// `HpkePrivateKey` wipes itself when dropped.
pub struct Gateway {
    key_id: u8,
    sk: HpkePrivateKey,
    keys: Vec<u8>,
}

impl Gateway {
    pub fn from_seed(key_id: u8, seed: &[u8; 32]) -> Result<Self, Error> {
        let (pk, sk) = <Lc as HpkeCrypto>::kem_key_gen_derand(KemAlgorithm::XWingDraft06, seed)
            .map_err(|_| Error::Crypto)?;
        let sk = HpkePrivateKey::new(sk);
        let pk = pk.as_slice();
        if pk.len() != NPK {
            return Err(Error::BadKey);
        }
        let cfg_len = 1 + 2 + NPK + 2 + 4;
        let mut keys = Vec::with_capacity(2 + cfg_len);
        keys.extend_from_slice(&(cfg_len as u16).to_be_bytes());
        keys.push(key_id);
        keys.extend_from_slice(&KEM_ID.to_be_bytes());
        keys.extend_from_slice(pk);
        keys.extend_from_slice(&4u16.to_be_bytes());
        keys.extend_from_slice(&KDF_ID.to_be_bytes());
        keys.extend_from_slice(&AEAD_ID.to_be_bytes());
        Ok(Gateway { key_id, sk, keys })
    }

    /// The `application/ohttp-keys` body served at `GATEWAY_PATH`.
    pub fn keys(&self) -> &[u8] {
        &self.keys
    }

    /// Opens an `ENC_REQUEST_LEN` request. The outer error means the
    /// encapsulation did not open, so no answer can be sealed (RFC 9458
    /// §5.2: answered unprotected). The inner error is a request that opened
    /// but is not a mailbox request: its answer is sealed with the returned
    /// sealer.
    #[allow(clippy::type_complexity)]
    pub fn open(&self, enc_request: &[u8]) -> Result<(Result<MailboxRequest, Error>, ResponseSealer), Error> {
        if enc_request.len() != ENC_REQUEST_LEN {
            return Err(Error::Malformed("ohttp request length"));
        }
        let (plain, sealer) = open_request(Suite::MAILBOX, self.key_id, &self.sk, enc_request)?;
        Ok((decode_request(&plain), sealer))
    }
}

impl ResponseSealer {
    /// Gateway: seals a mailbox answer into `ENC_RESPONSE_LEN` bytes.
    pub fn seal_mailbox(&self, status: u16, body: &[u8], entropy: &mut impl Entropy) -> Result<Vec<u8>, Error> {
        self.seal(&encode_response(status, body)?, entropy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    struct Fixed(u8);
    impl Entropy for Fixed {
        fn fill(&mut self, buf: &mut [u8]) {
            buf.fill(self.0);
        }
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.split_whitespace().collect::<String>()).unwrap()
    }

    const X25519_AES128: Suite = Suite { kem: 0x0020, kdf: 0x0001, aead: 0x0001 };

    /// RFC 9458 Appendix A: gateway open, exported secret, response seal and open.
    #[test]
    fn rfc9458_appendix_a() {
        let sk = HpkePrivateKey::new(h("3c168975674b2fa8e465970b79c8dcf09f1c741626480bd4c6162fc5b6a98e1a"));
        let keys_cfg = h("01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003");
        let enc_request = h("010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad1
            9dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e796
            5e7d86b83dd440b2c0185204b4d63525");
        assert_eq!(X25519_AES128.info(1), h("6d6573736167652f626874747020726571756573740001002000010001"));
        let (pt, sealer) = open_request(X25519_AES128, 1, &sk, &enc_request).unwrap();
        assert_eq!(*pt, h("00034745540568747470730b6578616d706c652e636f6d012f"));
        assert_eq!(sealer.secret, h("62d87a6ba569ee81014c2641f52bea36"));
        let nonce = h("c789e7151fcba46158ca84b04464910d");
        let (key, n) = response_keys(0x0001, &sealer.secret, &sealer.enc, &nonce).unwrap();
        assert_eq!(*key, h("5d0172a080e428b16d298c4ea0db620d"));
        assert_eq!(n, h("f6bf1aeb88d6df87007fa263"));
        let enc_response = sealer.seal_with_nonce(&nonce, &h("0140c8")).unwrap();
        assert_eq!(enc_response, h("c789e7151fcba46158ca84b04464910d86f9013e404feea014e7be4a441f234f857fbd"));
        let client = ResponseKey { suite_aead: 0x0001, secret: sealer.secret.clone(), enc: sealer.enc.clone() };
        assert_eq!(*client.open(&enc_response).unwrap(), h("0140c8"));
        // The single config is X25519: the mailbox client refuses it.
        let mut body = (keys_cfg.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(&keys_cfg);
        assert!(parse_keys(&body).is_err());
        // Wrong key id and a flipped ciphertext byte are refused.
        assert_eq!(open_request(X25519_AES128, 2, &sk, &enc_request).err(), Some(Error::BadKey));
        let mut bad = enc_request.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(open_request(X25519_AES128, 1, &sk, &bad).err(), Some(Error::Crypto));
    }

    /// draft-ietf-hpke-pq-05 Appendix A.5, the mailbox's suite: the seed's
    /// public key, the receiver's openings in sequence and its exports.
    #[test]
    fn hpke_pq_appendix_a5() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/hpke-pq-a5.json")).unwrap();
        let f = |x: &serde_json::Value, k: &str| h(x[k].as_str().unwrap());
        let seed: [u8; 32] = f(&v, "skRm").try_into().unwrap();
        let g = Gateway::from_seed(7, &seed).unwrap();
        assert_eq!(parse_keys(g.keys()).unwrap().pk, f(&v, "pkRm"));
        let hpke = Suite::MAILBOX.hpke().unwrap();
        let mut ctx = hpke.setup_receiver(&f(&v, "enc"), &g.sk, &f(&v, "info"), None, None, None).unwrap();
        for e in v["encryptions"].as_array().unwrap() {
            assert_eq!(ctx.open(&f(e, "aad"), &f(e, "ct")).unwrap(), f(e, "pt"));
        }
        for e in v["exports"].as_array().unwrap() {
            assert_eq!(ctx.export(&f(e, "context"), 32).unwrap(), f(e, "value"));
        }
        let mut other = hpke.setup_receiver(&f(&v, "enc"), &g.sk, b"other info", None, None, None).unwrap();
        let first = &v["encryptions"][0];
        assert!(other.open(&f(first, "aad"), &f(first, "ct")).is_err());
    }

    fn gateway() -> Gateway {
        Gateway::from_seed(7, &[9u8; 32]).unwrap()
    }

    #[test]
    fn mailbox_round_trip_every_op_one_size() {
        let g = gateway();
        let hash = keys_hash(g.keys());
        let id = [0xab; 16];
        let frame = vec![0x5a; FRAME_LEN];
        for (op, body) in [(Op::Put, &frame[..]), (Op::Get, &[][..]), (Op::Delete, &[][..])] {
            let (req, key) = encapsulate(g.keys(), &hash, op, &id, body).unwrap();
            assert_eq!(req.len(), ENC_REQUEST_LEN);
            let (got, sealer) = g.open(&req).unwrap();
            assert_eq!(got.unwrap(), MailboxRequest { op, id, frame: body.to_vec() });
            for (status, answer) in [(200u16, &frame[..]), (404, &[][..]), (201, &[][..])] {
                let resp = sealer.seal_mailbox(status, answer, &mut Fixed(3)).unwrap();
                assert_eq!(resp.len(), ENC_RESPONSE_LEN);
                assert_eq!(key.open_mailbox(&resp).unwrap(), (status, answer.to_vec()));
            }
        }
        // Two encapsulations of the same request differ (fresh HPKE ephemeral).
        let a = encapsulate(g.keys(), &hash, Op::Get, &id, &[]).unwrap().0;
        let b = encapsulate(g.keys(), &hash, Op::Get, &id, &[]).unwrap().0;
        assert_ne!(a, b);
    }

    #[test]
    fn plain_len_holds_the_longest_put_and_response() {
        let mut m = bhttp::Message::request(b"PUT".to_vec(), b"https".to_vec(), Vec::new(), format!("/m/{}", "0".repeat(32)).into_bytes());
        m.write_content(vec![0u8; FRAME_LEN]);
        let mut out = Vec::new();
        m.write_bhttp(bhttp::Mode::KnownLength, &mut out).unwrap();
        assert_eq!(out.len(), 4148);
        let mut r = bhttp::Message::response(bhttp::StatusCode::try_from(599u16).unwrap());
        r.write_content(vec![0u8; FRAME_LEN]);
        let mut out = Vec::new();
        r.write_bhttp(bhttp::Mode::KnownLength, &mut out).unwrap();
        assert!(out.len() <= PLAIN_LEN, "{}", out.len());
        assert_eq!(ENC_REQUEST_LEN, 5303);
        assert_eq!(ENC_RESPONSE_LEN, 4208);
    }

    #[test]
    fn keys_must_match_the_offer_hash() {
        let g = gateway();
        let other = Gateway::from_seed(7, &[8u8; 32]).unwrap();
        let hash = keys_hash(g.keys());
        let id = [1u8; 16];
        // Original: another gateway's keys under this offer's hash.
        assert!(encapsulate(other.keys(), &hash, Op::Get, &id, &[]).is_err());
        // Variant: this gateway's keys with one appended byte.
        let mut longer = g.keys().to_vec();
        longer.push(0);
        assert!(encapsulate(&longer, &hash, Op::Get, &id, &[]).is_err());
        // Variant: the right keys whose hash matches but the body is malformed.
        assert!(encapsulate(&longer, &keys_hash(&longer), Op::Get, &id, &[]).is_err());
        // Honest: the matching keys.
        assert!(encapsulate(g.keys(), &hash, Op::Get, &id, &[]).is_ok());
    }

    fn cfg(key_id: u8, kem: u16, pk_len: usize, syms: &[(u16, u16)]) -> Vec<u8> {
        let mut c = vec![key_id];
        c.extend_from_slice(&kem.to_be_bytes());
        c.extend(std::iter::repeat_n(0x11, pk_len));
        c.extend_from_slice(&((syms.len() * 4) as u16).to_be_bytes());
        for (k, a) in syms {
            c.extend_from_slice(&k.to_be_bytes());
            c.extend_from_slice(&a.to_be_bytes());
        }
        let mut out = (c.len() as u16).to_be_bytes().to_vec();
        out.extend(c);
        out
    }

    #[test]
    fn parse_keys_picks_x_wing_and_refuses_any_bad_entry() {
        let xw = cfg(4, KEM_ID, NPK, &[(1, 1), (KDF_ID, AEAD_ID)]);
        let x25519 = cfg(3, 0x0020, 32, &[(1, 1)]);
        // Honest: X25519 first, X-Wing second.
        let both = [x25519.clone(), xw.clone()].concat();
        assert_eq!(parse_keys(&both).unwrap().key_id, 4);
        // X-Wing without ChaCha20-Poly1305 is not chosen.
        assert!(parse_keys(&cfg(4, KEM_ID, NPK, &[(1, 1)])).is_err());
        // A well-formed X-Wing entry next to a broken one: the whole body is refused.
        let mut broken = x25519.clone();
        broken[1] += 1; // length one past the entry
        assert!(parse_keys(&[xw.clone(), broken].concat()).is_err());
        assert!(parse_keys(&[xw.clone(), vec![0]].concat()).is_err());
        assert!(parse_keys(&[xw.clone(), cfg(5, 0x9999, 32, &[(1, 3)])].concat()).is_err());
        assert!(parse_keys(&cfg(4, KEM_ID, NPK, &[])).is_err());
        let mut odd = cfg(4, KEM_ID, NPK, &[(KDF_ID, AEAD_ID)]);
        let n = odd.len();
        odd[n - 5] = 5; // algorithms length 5
        assert!(parse_keys(&odd).is_err());
        assert!(parse_keys(&[]).is_err());
        assert!(parse_keys(&vec![0u8; MAX_KEYS_LEN + 1]).is_err());
    }

    #[test]
    fn gateway_refuses_wrong_header_length_and_tampering() {
        let g = gateway();
        let hash = keys_hash(g.keys());
        let (req, _) = encapsulate(g.keys(), &hash, Op::Get, &[2; 16], &[]).unwrap();
        for (i, v) in [(0usize, 8u8), (2, 0x7b), (4, 2), (6, 1)] {
            let mut bad = req.clone();
            bad[i] = v;
            assert_eq!(g.open(&bad).err(), Some(Error::BadKey), "header byte {i}");
        }
        let mut flipped = req.clone();
        flipped[ENC_REQUEST_LEN - 1] ^= 1;
        assert_eq!(g.open(&flipped).err(), Some(Error::Crypto));
        assert!(g.open(&req[..ENC_REQUEST_LEN - 1]).is_err());
        assert!(g.open(&[req.clone(), vec![0]].concat()).is_err());
        assert!(g.open(&req).is_ok());
    }

    fn padded(m: &bhttp::Message, mode: bhttp::Mode) -> Vec<u8> {
        let mut out = Vec::new();
        m.write_bhttp(mode, &mut out).unwrap();
        out.resize(PLAIN_LEN, 0);
        out
    }

    fn req(method: &str, authority: &str, path: &str, content: &[u8]) -> bhttp::Message {
        let mut m = bhttp::Message::request(method.into(), b"https".to_vec(), authority.into(), path.into());
        m.write_content(content);
        m
    }

    #[test]
    fn decode_request_is_strict() {
        let id = [0xcd; 16];
        let path = format!("/m/{}", hex16(&id));
        let frame = vec![1u8; FRAME_LEN];
        let km = bhttp::Mode::KnownLength;
        // Honest.
        assert!(decode_request(&padded(&req("PUT", "", &path, &frame), km)).is_ok());
        assert!(decode_request(&padded(&req("GET", "", &path, &[]), km)).is_ok());
        let mut nonzero = encode_request(Op::Get, &id, &[]).unwrap();
        *nonzero.last_mut().unwrap() = 1;
        let mut hdr = req("GET", "", &path, &[]);
        hdr.put_header("x", "y");
        let mut trl = req("GET", "", &path, &[]);
        trl.put_trailer("x", "y");
        let bad = [
            ("nonzero padding", nonzero),
            ("authority", padded(&req("GET", "d.example", &path, &[]), km)),
            ("upper hex", padded(&req("GET", "", &path.to_uppercase().replace("/M/", "/m/"), &[]), km)),
            ("short id", padded(&req("GET", "", &path[..path.len() - 2], &[]), km)),
            ("other path", padded(&req("GET", "", "/x", &[]), km)),
            ("method", padded(&req("POST", "", &path, &[]), km)),
            ("put no frame", padded(&req("PUT", "", &path, &[]), km)),
            ("put short frame", padded(&req("PUT", "", &path, &frame[1..]), km)),
            ("get with content", padded(&req("GET", "", &path, &[1]), km)),
            ("delete with content", padded(&req("DELETE", "", &path, &frame), km)),
            ("header", padded(&hdr, km)),
            ("trailer", padded(&trl, km)),
            ("chunked", padded(&req("GET", "", &path, &[]), bhttp::Mode::IndeterminateLength)),
            ("response", encode_response(200, &[]).unwrap()),
            ("short", encode_request(Op::Get, &id, &[]).unwrap()[..PLAIN_LEN - 1].to_vec()),
        ];
        for (what, b) in bad {
            assert!(decode_request(&b).is_err(), "{what}");
        }
        assert!(encode_request(Op::Put, &id, &[]).is_err());
        assert!(encode_request(Op::Get, &id, &frame).is_err());
    }

    #[test]
    fn decode_response_is_strict() {
        assert_eq!(decode_response(&encode_response(409, &[]).unwrap()).unwrap(), (409, vec![]));
        assert!(encode_response(100, &[]).is_err());
        assert!(encode_response(200, &vec![0; FRAME_LEN + 1]).is_err());
        let mut m = bhttp::Message::response(bhttp::StatusCode::try_from(200u16).unwrap());
        m.put_header("x", "y");
        assert!(decode_response(&padded(&m, bhttp::Mode::KnownLength)).is_err());
        let mut big = bhttp::Message::response(bhttp::StatusCode::try_from(200u16).unwrap());
        big.write_content(vec![0u8; FRAME_LEN + 1]);
        assert!(decode_response(&padded(&big, bhttp::Mode::KnownLength)).is_err());
        assert!(decode_response(&encode_request(Op::Get, &[0; 16], &[]).unwrap()).is_err());
        let mut nz = encode_response(204, &[]).unwrap();
        nz[PLAIN_LEN - 1] = 9;
        assert!(decode_response(&nz).is_err());
    }

    #[test]
    fn client_refuses_wrong_size_or_tampered_response() {
        let g = gateway();
        let hash = keys_hash(g.keys());
        let (req, key) = encapsulate(g.keys(), &hash, Op::Get, &[3; 16], &[]).unwrap();
        let (_, sealer) = g.open(&req).unwrap();
        let resp = sealer.seal_mailbox(404, &[], &mut Fixed(1)).unwrap();
        let mut t = resp.clone();
        t[40] ^= 1;
        assert!(key.open_mailbox(&t).is_err());
        assert!(key.open_mailbox(&resp[..ENC_RESPONSE_LEN - 1]).is_err());
        // An answer sealed for another request does not open.
        let (req2, _) = encapsulate(g.keys(), &hash, Op::Get, &[3; 16], &[]).unwrap();
        let (_, sealer2) = g.open(&req2).unwrap();
        assert!(key.open_mailbox(&sealer2.seal_mailbox(404, &[], &mut Fixed(1)).unwrap()).is_err());
        assert_eq!(key.open_mailbox(&resp).unwrap(), (404, vec![]));
    }

    #[test]
    fn response_key_open_checks_length_before_splitting() {
        let g = gateway();
        let (req, key) = encapsulate(g.keys(), &keys_hash(g.keys()), Op::Get, &[4; 16], &[]).unwrap();
        let (_, sealer) = g.open(&req).unwrap();
        let resp = sealer.seal_mailbox(404, &[], &mut Fixed(2)).unwrap();
        let short = Error::Malformed("ohttp response length");
        // Shorter than the nonce, and one byte short of nonce plus tag.
        assert_eq!(key.open(&resp[..RESPONSE_NONCE_LEN - 1]).err(), Some(short.clone()));
        assert_eq!(key.open(&resp[..RESPONSE_NONCE_LEN + TAG_LEN - 1]).err(), Some(short));
        // Nonce plus tag exactly passes the length check and fails to open.
        assert_eq!(key.open(&resp[..RESPONSE_NONCE_LEN + TAG_LEN]).err(), Some(Error::Crypto));
        assert!(key.open(&resp).is_ok());
    }

    #[test]
    fn pad_takes_plain_len_and_refuses_one_more() {
        assert_eq!(pad(vec![7; PLAIN_LEN]).unwrap(), vec![7; PLAIN_LEN]);
        assert_eq!(pad(vec![7; PLAIN_LEN + 1]).err(), Some(Error::TooLarge));
        assert_eq!(pad(vec![7; 3]).unwrap().len(), PLAIN_LEN);
    }

    /// A keys body of exactly `len` bytes: the given entries, the first of
    /// which is stretched with extra (1, 1) algorithm pairs to fill it.
    fn keys_body(len: usize, entries: &[(u8, u16, usize)]) -> Vec<u8> {
        let base: usize = entries.iter().map(|&(id, kem, n)| cfg(id, kem, n, &[(1, 1)]).len()).sum::<usize>() + 4;
        assert!(len >= base && (len - base).is_multiple_of(4), "len {len} base {base}");
        let extra = (len - base) / 4;
        let mut out = Vec::new();
        for (i, &(id, kem, n)) in entries.iter().enumerate() {
            let mut syms = vec![(1u16, 1u16); if i == 0 { 1 + extra } else { 1 }];
            if kem == KEM_ID {
                syms.push((KDF_ID, AEAD_ID));
            }
            out.extend(cfg(id, kem, n, &syms));
        }
        assert_eq!(out.len(), len);
        out
    }

    #[test]
    fn parse_keys_reads_every_registered_kem_up_to_max_len() {
        // Every KEM the parser knows besides X-Wing, then X-Wing.
        let all = [(1, 0x0020, 32), (2, 0x0010, 65), (3, 0x0011, 97), (4, 0x0012, 133), (5, 0x0021, 56), (6, 0x0020, 32), (7, KEM_ID, NPK)];
        assert_eq!(parse_keys(&keys_body(MAX_KEYS_LEN, &all)).unwrap().key_id, 7);
        for i in 1..5 {
            let one = [all[i], all[6]];
            let b = keys_body(cfg(0, all[i].1, all[i].2, &[(1, 1)]).len() + cfg(0, KEM_ID, NPK, &[(1, 1), (1, 3)]).len(), &one);
            assert_eq!(parse_keys(&b).unwrap().key_id, 7, "kem {:#06x}", all[i].1);
        }
        // One byte past the limit, otherwise well formed, is refused for its length.
        let over = [(1, 0x0020, 32), (2, 0x0010, 65), (3, 0x0011, 97), (4, 0x0012, 133), (5, 0x0021, 56), (7, KEM_ID, NPK)];
        assert_eq!(parse_keys(&keys_body(MAX_KEYS_LEN + 1, &over)).err(), Some(Error::Malformed("ohttp keys length")));
        assert_eq!(parse_keys(&[]).err(), Some(Error::Malformed("ohttp keys length")));
    }

    /// A known-length response (RFC 9292 §3), padded: [`decode_response`]
    /// input with chosen informational responses and trailer.
    fn raw_response(informational: bool, trailer: bool) -> Vec<u8> {
        let mut b = vec![0x01];
        if informational {
            b.extend([0x40, 0x64, 0x00]); // 100, empty field section
        }
        b.extend([0x40, 0xc8, 0x00, 0x00]); // 200, no header, no content
        if trailer {
            b.extend([0x04, 0x01, b'x', 0x01, b'y']);
        } else {
            b.push(0x00);
        }
        b.resize(PLAIN_LEN, 0);
        b
    }

    #[test]
    fn decode_response_refuses_trailer_or_informational_alone() {
        assert_eq!(decode_response(&raw_response(false, false)).unwrap(), (200, vec![]));
        assert!(decode_response(&raw_response(false, true)).is_err());
        assert!(decode_response(&raw_response(true, false)).is_err());
        assert!(decode_response(&raw_response(true, true)).is_err());
    }
}

#[cfg(test)]
mod xwing_seed {
    use super::*;
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    /// The key configuration's public key is the X-Wing public key of the
    /// seed, as the X-Wing draft-06 vector in tests/vectors gives it.
    #[test]
    fn gateway_public_key_is_the_x_wing_key_of_its_seed() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/xwing-draft06.json")).unwrap();
        let case = &v["tests"][0];
        let sk: [u8; 32] = hex::decode(case["sk"].as_str().unwrap()).unwrap().try_into().unwrap();
        let pk = hex::decode(case["pk"].as_str().unwrap()).unwrap();
        let g = Gateway::from_seed(1, &sk).unwrap();
        assert_eq!(&g.keys()[5..5 + NPK], &pk[..]);
    }
}

#[cfg(test)]
mod python_vectors {
    use super::*;
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    struct Given(Vec<u8>);
    impl Entropy for Given {
        fn fill(&mut self, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0);
        }
    }

    /// Requests encapsulated by diff/ohttp_ref.py (`make`): the Rust gateway
    /// opens each, and seals the recorded answer to the same bytes.
    #[test]
    fn python_requests_open_here() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/ohttp-python.json")).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 6);
        let hx = |c: &serde_json::Value, k: &str| hex::decode(c[k].as_str().unwrap()).unwrap();
        for c in cases {
            let seed: [u8; 32] = hx(c, "seed").try_into().unwrap();
            let g = Gateway::from_seed(c["key_id"].as_u64().unwrap() as u8, &seed).unwrap();
            assert_eq!(keys_hash(g.keys()).to_vec(), hx(c, "keys_hash"));
            let (req, sealer) = g.open(&hx(c, "enc_request")).unwrap();
            let req = req.unwrap();
            let op = match c["op"].as_str().unwrap() {
                "PUT" => Op::Put,
                "GET" => Op::Get,
                _ => Op::Delete,
            };
            assert_eq!(req, MailboxRequest { op, id: hx(c, "id").try_into().unwrap(), frame: hx(c, "frame") });
            let status = c["status"].as_u64().unwrap() as u16;
            let resp = sealer.seal_mailbox(status, &hx(c, "body"), &mut Given(hx(c, "response_nonce"))).unwrap();
            assert_eq!(resp, hx(c, "enc_response"));
        }
    }
}

#[cfg(test)]
mod inner_errors {
    use super::*;
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    /// A request that decrypts but is not a mailbox request still gets a
    /// sealed answer (RFC 9458 §5.2); one that does not decrypt gets none.
    #[test]
    fn malformed_inside_is_answered_sealed() {
        let g = Gateway::from_seed(7, &[9u8; 32]).unwrap();
        let cfg = parse_keys(g.keys()).unwrap();
        let mut bad_plain = encode_request(Op::Get, &[4; 16], &[]).unwrap();
        bad_plain[PLAIN_LEN - 1] = 1;
        let (req, key) = seal_request(Suite::MAILBOX, &cfg, &bad_plain).unwrap();
        let (inner, sealer) = g.open(&req).unwrap();
        assert!(inner.is_err());
        let resp = sealer.seal_mailbox(400, &[], &mut crate::crypto::OsEntropy).unwrap();
        assert_eq!(key.open_mailbox(&resp).unwrap(), (400, vec![]));
        let mut flipped = req.clone();
        flipped[100] ^= 1;
        assert!(g.open(&flipped).is_err());
    }
}
