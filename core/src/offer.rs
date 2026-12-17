//! Pairing offer (docs/CONNECT.md §2).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::{Reader, Writer};
use crate::crypto::sha256;
use crate::Error;

pub const VERSION: u8 = 0x03;
pub const TEXT_PREFIX: &str = "zeconnect1:";
/// Longest offer lifetime an app may set.
pub const MAX_TTL_SECS: u64 = 300;
/// How far ahead of the wallet's clock the app's clock may run: a wallet
/// refuses an offer expiring more than MAX_TTL_SECS + MAX_SKEW_SECS after
/// its own `now`.
pub const MAX_SKEW_SECS: u64 = 300;

/// A pairing offer. `psk` is wiped when the offer is dropped and is never
/// printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Offer {
    pub psk: [u8; 32],
    pub commit: [u8; 32],
    pub expiry: u64,
    pub relay: String,
    pub ohttp_relay: String,
    pub keys_hash: [u8; 32],
    pub app_name: String,
}

/// Where both sides reach the mailbox (§2, §3.1): the directory, the
/// Oblivious HTTP relay that forwards to its gateway, and the hash of the
/// gateway's key configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub relay: String,
    pub ohttp_relay: String,
    pub keys_hash: [u8; 32],
}

impl core::fmt::Debug for Offer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Offer")
            .field("psk", &"<redacted>")
            .field("commit", &self.commit)
            .field("expiry", &self.expiry)
            .field("relay", &self.relay)
            .field("ohttp_relay", &self.ohttp_relay)
            .field("keys_hash", &self.keys_hash)
            .field("app_name", &self.app_name)
            .finish()
    }
}

pub fn commit_to(pk: &[u8]) -> [u8; 32] {
    sha256(&[b"zeconnect/v1/commit", pk])
}

/// An absolute https URL (http too with `dev-relay`) whose host is not
/// empty, with an optional port of 1..=65535, no userinfo, and no
/// backslash, whitespace or control character (CONNECT §2).
/// The directory's `relay` is an origin: an https URL with a host and an
/// optional port, and no path, query or fragment, not even a lone `/` (§2),
/// so `{relay}/m/…` and `{relay}/.well-known/ohttp-gateway` join one way.
pub(crate) fn check_origin(relay: &str) -> Result<(), Error> {
    check_relay(relay)?;
    let rest = relay.split_once("://").map_or("", |(_, r)| r);
    if rest.contains(['/', '?', '#']) {
        return Err(Error::Malformed("relay must be an origin"));
    }
    Ok(())
}

fn check_relay(relay: &str) -> Result<(), Error> {
    const BAD: Error = Error::Malformed("relay must be an https URL with a host");
    let rest = match relay.strip_prefix("https://") {
        Some(r) => r,
        None if cfg!(feature = "dev-relay") => relay.strip_prefix("http://").ok_or(BAD)?,
        None => return Err(BAD),
    };
    if relay.chars().any(|c| c.is_whitespace() || c.is_control())
        || rest.contains('\\')
    {
        return Err(BAD);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(BAD);
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, tail) = v6.split_once(']').ok_or(BAD)?;
            match tail {
                "" => (host, None),
                t => (host, Some(t.strip_prefix(':').ok_or(BAD)?)),
            }
        }
        None => match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    let port_ok = port.is_none_or(|p| {
        p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && matches!(p.parse::<u32>(), Ok(1..=65535))
    });
    if host.is_empty() || host.contains(['[', ']']) || !port_ok {
        return Err(BAD);
    }
    Ok(())
}

impl Offer {
    /// The offer's bytes, which carry `psk`: wiped when dropped.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        check_origin(&self.relay)?;
        check_relay(&self.ohttp_relay)?;
        // Sized for the longest offer, so the buffer is never reallocated and
        // leaves no unwiped copy of `psk` behind.
        crate::payment::check_shown_text(&self.app_name)?;
        let mut w = Writer(Vec::with_capacity(1 + 32 + 32 + 8 + 3 * (1 + 200) + 32));
        w.u8(VERSION).bytes(&self.psk).bytes(&self.commit).u64(self.expiry);
        let out = w
            .str8(&self.relay, 1, 200)
            .and_then(|w| w.str8(&self.ohttp_relay, 1, 200))
            .map(|w| w.bytes(&self.keys_hash))
            .and_then(|w| w.str8(&self.app_name, 1, 200))
            .map(|_| ());
        let bytes = Zeroizing::new(w.0);
        out?;
        Ok(bytes)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(b);
        if r.u8()? != VERSION {
            return Err(Error::Malformed("offer version"));
        }
        let psk = r.array()?;
        let commit = r.array()?;
        let expiry = r.u64()?;
        let relay = r.str8(1, 200)?;
        let ohttp_relay = r.str8(1, 200)?;
        let keys_hash = r.array()?;
        let app_name = r.str8(1, 200)?;
        r.finish()?;
        check_origin(&relay)?;
        check_relay(&ohttp_relay)?;
        crate::payment::check_shown_text(&app_name)?;
        Ok(Offer { psk, commit, expiry, relay, ohttp_relay, keys_hash, app_name })
    }

    pub fn route(&self) -> Route {
        Route { relay: self.relay.clone(), ohttp_relay: self.ohttp_relay.clone(), keys_hash: self.keys_hash }
    }

    pub fn to_text(&self) -> Result<String, Error> {
        Ok(format!("{TEXT_PREFIX}{}", URL_SAFE_NO_PAD.encode(&*self.encode()?)))
    }

    /// Parses `zeconnect1:<base64url>`; returns the offer and its exact bytes.
    pub fn from_text(text: &str) -> Result<(Self, Zeroizing<Vec<u8>>), Error> {
        let b64 = text.strip_prefix(TEXT_PREFIX).ok_or(Error::Malformed("offer prefix"))?;
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD.decode(b64).map_err(|_| Error::Malformed("offer base64"))?,
        );
        if *Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes)) != b64 {
            return Err(Error::Malformed("offer base64 not canonical"));
        }
        let offer = Offer::decode(&bytes)?;
        Ok((offer, bytes))
    }
}
