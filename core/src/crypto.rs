//! Primitive wrappers (docs/CONNECT.md §1). Every primitive comes from libcrux;
//! this module only fixes parameters and lengths.

use libcrux_kem::{Algorithm, Ct, PrivateKey, PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;

pub const KEM_PK_LEN: usize = 1216;
pub const KEM_CT_LEN: usize = 1120;
pub const KEM_SEED_LEN: usize = 32;
pub const KEM_ENC_SEED_LEN: usize = 64;
pub const TAG_LEN: usize = 16;
pub const FRAME_LEN: usize = 4096;

/// Randomness source. Production uses the OS; tests use a seeded stream so that
/// vectors are reproducible by a second implementation.
pub trait Entropy {
    fn fill(&mut self, buf: &mut [u8]);
}

/// Operating-system randomness (getrandom).
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) {
        use rand::TryRng;
        rand::rngs::SysRng
            .try_fill_bytes(buf)
            .expect("operating system randomness unavailable");
    }
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    libcrux_sha2::sha256(&parts.concat())
}

/// HKDF-SHA256 output, wiped when dropped.
pub fn hkdf<const L: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; L]> {
    let mut out = Zeroizing::new([0u8; L]);
    libcrux_hkdf::hkdf(libcrux_hkdf::Algorithm::Sha256, &mut out[..], salt, ikm, info)
        .expect("HKDF-SHA256 with L <= 8160");
    out
}

/// HKDF-Extract SHA-256: the pseudorandom key, wiped when dropped.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut prk = Zeroizing::new([0u8; 32]);
    libcrux_hkdf::extract(libcrux_hkdf::Algorithm::Sha256, &mut prk[..], salt, ikm)
        .expect("HKDF-Extract SHA-256");
    prk
}

pub fn hkdf_expand<const L: usize>(prk: &[u8; 32], info: &[u8]) -> [u8; L] {
    let mut out = [0u8; L];
    libcrux_hkdf::expand(libcrux_hkdf::Algorithm::Sha256, &mut out, prk, info)
        .expect("HKDF-Expand SHA-256 with L <= 8160");
    out
}

/// Nonce = 4 zero bytes || u64 big-endian counter (docs/CONNECT.md §1).
fn nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..].copy_from_slice(&n.to_be_bytes());
    out
}

/// ChaCha20-Poly1305. The caller guarantees (key, n) is never reused.
pub fn seal(key: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut ct = vec![0u8; pt.len() + TAG_LEN];
    libcrux_chacha20poly1305::encrypt(key, pt, &mut ct, ad, &nonce(n)).expect("AEAD encrypt");
    ct
}

pub fn open(key: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Result<Vec<u8>, Error> {
    if ct.len() < TAG_LEN {
        return Err(Error::Crypto);
    }
    let mut pt = vec![0u8; ct.len() - TAG_LEN];
    libcrux_chacha20poly1305::decrypt(key, &mut pt, ct, ad, &nonce(n)).map_err(|_| Error::Crypto)?;
    Ok(pt)
}

/// X-Wing decapsulation key, stored as its 32-byte seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KemSecret([u8; KEM_SEED_LEN]);

impl KemSecret {
    pub fn from_seed(seed: [u8; KEM_SEED_LEN]) -> Self {
        KemSecret(seed)
    }
    pub fn seed(&self) -> &[u8; KEM_SEED_LEN] {
        &self.0
    }
}

pub fn kem_keygen(rng: &mut dyn Entropy) -> (KemSecret, [u8; KEM_PK_LEN]) {
    let mut seed = [0u8; KEM_SEED_LEN];
    rng.fill(&mut seed);
    let pk = kem_public(&seed);
    (KemSecret(seed), pk)
}

pub fn kem_public(seed: &[u8; KEM_SEED_LEN]) -> [u8; KEM_PK_LEN] {
    let (_, pk) = libcrux_kem::key_gen_derand(Algorithm::XWingKemDraft06, seed)
        .expect("X-Wing keygen from a 32-byte seed");
    pk.encode().try_into().expect("X-Wing public key is 1216 bytes")
}

/// Decodes and validates an X-Wing public key (FIPS 203 §7.2 modulus check on
/// the ML-KEM part, performed by libcrux on decode).
pub fn kem_check_public(bytes: &[u8]) -> Result<PublicKey, Error> {
    if bytes.len() != KEM_PK_LEN {
        return Err(Error::BadKey);
    }
    PublicKey::decode(Algorithm::XWingKemDraft06, bytes).map_err(|_| Error::BadKey)
}

/// The shared secret is wiped when dropped; the encoding libcrux returns is
/// wiped here. libcrux-kem's own key and secret types implement no wiping.
pub fn kem_encaps(pk: &[u8], rng: &mut dyn Entropy) -> Result<(Zeroizing<[u8; 32]>, [u8; KEM_CT_LEN]), Error> {
    let pk = kem_check_public(pk)?;
    let mut eseed = [0u8; KEM_ENC_SEED_LEN];
    rng.fill(&mut eseed);
    let r = pk.encapsulate_derand(&eseed);
    eseed.zeroize();
    let (ss, ct) = r.map_err(|_| Error::Crypto)?;
    let ss = secret32(Zeroizing::new(ss.encode()))?;
    let ct: [u8; KEM_CT_LEN] = ct.encode().try_into().map_err(|_| Error::Crypto)?;
    Ok((ss, ct))
}

/// As [`kem_encaps`]: the shared secret and its encoding are wiped.
pub fn kem_decaps(sk: &KemSecret, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if ct.len() != KEM_CT_LEN {
        return Err(Error::Crypto);
    }
    let ct = Ct::decode(Algorithm::XWingKemDraft06, ct).map_err(|_| Error::Crypto)?;
    let sk = PrivateKey::decode(Algorithm::XWingKemDraft06, &sk.0).map_err(|_| Error::Crypto)?;
    let ss = ct.decapsulate(&sk).map_err(|_| Error::Crypto)?;
    secret32(Zeroizing::new(ss.encode()))
}

/// Copies a 32-byte secret out of `bytes`, which is wiped on return.
fn secret32(bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut out = Zeroizing::new([0u8; 32]);
    if bytes.len() != 32 {
        return Err(Error::Crypto);
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}
