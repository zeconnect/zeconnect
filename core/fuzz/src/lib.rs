//! Shared fixtures for the fuzz targets: deterministic entropy and an
//! honest pairing.

use zeconnect::crypto::{Entropy, sha256};
use zeconnect::handshake::{AppPairing, Paired, WalletPairing};
use zeconnect::messages::{AppHello, CAP_LIFECYCLE, CAP_MULTI_RECIPIENT, CAP_NU63, CAP_QUERIES, CAP_SWAPS, Network, WalletHello};

pub const NOW: u64 = 1_800_000_000;

/// SHA-256(seed || counter) stream.
pub struct Seeded(pub [u8; 32], pub u64);
impl Entropy for Seeded {
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let b = sha256(&[&self.0, &self.1.to_be_bytes()]);
            self.1 += 1;
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
    }
}

pub fn wh() -> WalletHello {
    WalletHello { wallet_name: "w".into(), network: Network::Test, caps: CAP_MULTI_RECIPIENT | CAP_NU63 | CAP_QUERIES, max_payments: 0 }
}

/// [`wh`] that also declares `lifecycle` (§6.7) and `swaps`.
pub fn lifecycle_wh() -> WalletHello {
    WalletHello { caps: wh().caps | CAP_LIFECYCLE | CAP_SWAPS, ..wh() }
}

pub fn ah() -> AppHello {
    AppHello { app_name: "a".into(), max_zat: 100_000_000, return_link: None }
}

/// An app offer, its message 0 and the wallet that scanned it.
pub fn offer(seed: u8) -> (AppPairing, zeconnect::Outgoing, WalletPairing, Seeded, Seeded) {
    offer_with(seed, wh())
}

/// [`offer`] scanned by a wallet that sends `hello`.
pub fn offer_with(seed: u8, hello: WalletHello) -> (AppPairing, zeconnect::Outgoing, WalletPairing, Seeded, Seeded) {
    let mut ra = Seeded([seed; 32], 0);
    let rw = Seeded([seed ^ 0xFF; 32], 0);
    let (app, m0) = AppPairing::new(&zeconnect::offer::Route { relay: "https://relay.example".into(), ohttp_relay: "https://ohttp.example".into(), keys_hash: [5; 32] }, ah(), NOW, 120, &mut ra).unwrap();
    let w = WalletPairing::from_offer_text(&app.offer_text().unwrap(), NOW, hello).unwrap();
    (app, m0, w, ra, rw)
}

/// A completed honest pairing: (app side, wallet side).
pub fn pair(seed: u8) -> (Paired<WalletHello>, Paired<AppHello>) {
    pair_with(seed, wh())
}

/// [`pair`] with a wallet that sends `hello`.
pub fn pair_with(seed: u8, hello: WalletHello) -> (Paired<WalletHello>, Paired<AppHello>) {
    let (mut app, m0, mut w, mut ra, mut rw) = offer_with(seed, hello);
    let m1 = w.on_msg0(&m0.frame, NOW, &mut rw).unwrap();
    let (pa, m2) = app.on_msg1(&m1.frame, NOW + 1, &mut ra).unwrap();
    let pw = w.on_msg2(&m2.frame, NOW).unwrap();
    (pa, pw)
}

/// `data` as exactly `n` bytes: cut, or padded with zeros.
pub fn fit<const N: usize>(data: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let k = data.len().min(N);
    out[..k].copy_from_slice(&data[..k]);
    out
}

/// Byte cursor over the fuzz input.
pub struct Input<'a>(pub &'a [u8]);
impl<'a> Input<'a> {
    pub fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from(self.u8()?) << 8 | u16::from(self.u8()?))
    }
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let k = n.min(self.0.len());
        let (a, b) = self.0.split_at(k);
        self.0 = b;
        a
    }
}
