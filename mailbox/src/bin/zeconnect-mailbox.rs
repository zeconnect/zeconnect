//! zeconnect-mailbox [listen addr, default 127.0.0.1:8787] [--retention-secs N]
//!                   [--seed-file PATH] [--key-id N]
//!                   [--max-frames N] [--store-file PATH [--store-key-file PATH]]
//!                   [--relay-key-file PATH]
//!
//! N defaults to `DEFAULT_RETENTION` (14 days) and is at least RESEND,
//! the same 14 days; docs/CONNECT.md §3.
//! At most `--max-frames` frames are held (default 100 000); a PUT past it
//! answers 503. With `--store-file` they are kept in that file, which needs
//! `SLOT_LEN` bytes of disk for each frame held at once:
//! - alone, sealed under a key held only in memory (`Store::with_file`):
//!   the file is emptied at start and a restart drops every frame;
//! - with `--store-key-file`, sealed under the 32-byte key in that file
//!   (`Store::open_file`): frames held at a restart are held again until
//!   their retention ends. When the key file does not exist it is created
//!   with mode 0600 and the store file emptied; a store file written under
//!   another key stops the start (exit 2) and is left as it is. A store
//!   file that is missing, empty or cut short inside its header while the
//!   key file exists starts an empty store, and a `warning:` line on stderr
//!   says so.
//!
//! The seed file holds the gateway's 32-byte X-Wing seed (§3.1), created
//! with mode 0600 when it does not exist; without it a new key is made for
//! this run only. The key id defaults to 1. The hash an offer carries for
//! this gateway (`keys_hash`) is printed at start.
//!
//! With `--relay-key-file`, a POST to the gateway is answered 403 unless it
//! carries the 32-byte key in that file, hex, in `Zeconnect-Relay-Key`: the
//! OHTTP relay sends it (its own `--relay-key-file`), so a request reaches
//! the store only through the relay and its admission bound. The file is
//! created with mode 0600 when it does not exist. Without it any POST is
//! taken.
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use zeconnect::crypto::{Entropy, OsEntropy};
use zeconnect::ohttp::{Gateway, keys_hash};
use zeroize::Zeroizing;

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(2)
}

/// The 32 bytes in the file at `path`, and whether this call created it
/// (with mode 0600, from fresh randomness) because it did not exist.
fn load_secret(path: &str, what: &str) -> ([u8; 32], bool) {
    let mut secret = [0u8; 32];
    match std::fs::read(path) {
        Ok(b) => (b.try_into().unwrap_or_else(|_| fail(&format!("the {what} file must hold exactly 32 bytes"))), false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            OsEntropy.fill(&mut secret);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap_or_else(|e| fail(&format!("cannot create {path}: {e}")));
            f.write_all(&secret).and_then(|_| f.sync_all()).unwrap_or_else(|e| fail(&format!("cannot write {path}: {e}")));
            (secret, true)
        }
        Err(e) => fail(&format!("cannot read {path}: {e}")),
    }
}

fn load_seed(path: Option<&str>) -> [u8; 32] {
    match path {
        Some(path) => load_secret(path, "seed").0,
        None => {
            let mut seed = [0u8; 32];
            OsEntropy.fill(&mut seed);
            seed
        }
    }
}

fn main() {
    let mut addr = "127.0.0.1:8787".to_owned();
    let mut retention = zeconnect_mailbox::DEFAULT_RETENTION;
    let mut seed_file = None;
    let mut key_id = 1u8;
    let mut max_frames = 100_000usize;
    let mut store_file = None;
    let mut store_key_file = None;
    let mut relay_key_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--retention-secs" => {
                let n: u64 = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&n| n >= zeconnect::session::REKEY_RESEND_SECS)
                    .unwrap_or_else(|| {
                        fail(&format!(
                            "--retention-secs needs a whole number of seconds, at least {} (RESEND, CONNECT §3)",
                            zeconnect::session::REKEY_RESEND_SECS
                        ))
                    });
                retention = Duration::from_secs(n);
            }
            "--seed-file" => seed_file = Some(args.next().unwrap_or_else(|| fail("--seed-file needs a path"))),
            "--store-file" => store_file = Some(args.next().unwrap_or_else(|| fail("--store-file needs a path"))),
            "--store-key-file" => {
                store_key_file = Some(args.next().unwrap_or_else(|| fail("--store-key-file needs a path")))
            }
            "--relay-key-file" => {
                relay_key_file = Some(args.next().unwrap_or_else(|| fail("--relay-key-file needs a path")))
            }
            "--max-frames" => {
                max_frames = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&n| (1..=zeconnect_mailbox::MAX_FRAMES).contains(&n))
                    .unwrap_or_else(|| fail(&format!("--max-frames needs 1..={}", zeconnect_mailbox::MAX_FRAMES)))
            }
            "--key-id" => {
                key_id = args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| fail("--key-id needs 0..=255"))
            }
            _ => addr = a,
        }
    }
    let seed = load_seed(seed_file.as_deref());
    let gateway = Gateway::from_seed(key_id, &seed).unwrap_or_else(|_| fail("gateway key"));
    let hash: String = keys_hash(gateway.keys()).iter().map(|b| format!("{b:02x}")).collect();
    let listener = std::net::TcpListener::bind(&addr).unwrap_or_else(|e| fail(&format!("bind {addr}: {e}")));
    // The address bound, which names the port the OS chose for `:0`.
    let bound = listener.local_addr().unwrap_or_else(|e| fail(&format!("bind {addr}: {e}")));
    if store_key_file.is_some() && store_file.is_none() {
        fail("--store-key-file needs --store-file");
    }
    let mut kept = String::new();
    let store = match (&store_file, &store_key_file) {
        (None, _) => zeconnect_mailbox::Store::new(max_frames, retention),
        (Some(p), None) => zeconnect_mailbox::Store::with_file(Path::new(p), max_frames, retention)
            .unwrap_or_else(|e| fail(&format!("cannot open {p}: {e}"))),
        (Some(p), Some(k)) => {
            let (key, created) = load_secret(k, "store key");
            let key = Zeroizing::new(key);
            if created {
                kept = ", a new store key".to_owned();
                zeconnect_mailbox::Store::create_file(Path::new(p), &key, max_frames, retention)
                    .unwrap_or_else(|e| fail(&format!("cannot open {p}: {e}")))
            } else {
                let (s, l) = zeconnect_mailbox::Store::open_file(Path::new(p), &key, max_frames, retention)
                    .unwrap_or_else(|e| fail(&format!("cannot open {p}: {e}")));
                if let Some(n) = l.short {
                    let was = match n {
                        0 => "missing or empty".to_owned(),
                        n => format!("cut short inside its header ({n} of {} bytes)", zeconnect_mailbox::HEADER_LEN),
                    };
                    eprintln!(
                        "warning: {p} was {was} while its key file exists: the store starts empty. \
                         Unless the first start was stopped before it wrote the file, every frame it held is lost"
                    );
                }
                kept = format!(", {} held again, {} expired, {} unopened", l.held, l.expired, l.unopened);
                s
            }
        }
    };
    eprintln!(
        "zeconnect-mailbox listening on {bound}, retention {} s, at most {max_frames} frames{}{kept}",
        retention.as_secs(),
        match (&store_file, &store_key_file) {
            (None, _) => "",
            (Some(_), None) => " in a file",
            (Some(_), Some(_)) => " in a file kept across restarts",
        }
    );
    // The relay key file is complete before the keys_hash line, which is
    // the signal that the mailbox is ready.
    let relay_key = relay_key_file.as_deref().map(|p| load_secret(p, "relay key").0);
    if relay_key.is_some() {
        eprintln!("zeconnect-mailbox takes a POST only with the relay key");
    }
    println!("keys_hash {hash}");
    let _ = std::io::stdout().flush();
    let limits = zeconnect_mailbox::http::LIMITS;
    let served = zeconnect_mailbox::serve_admitting(listener, limits, Arc::new(store), Arc::new(gateway), relay_key);
    fail(&format!("serve {addr}: {served:?}"))
}
