//! zeconnect-mailbox [listen addr, default 127.0.0.1:8787] [--retention-secs N]
//!                   [--seed-file PATH] [--key-id N]
//!                   [--max-frames N] [--store-file PATH]
//!
//! N defaults to `DEFAULT_RETENTION` (14 days); docs/CONNECT.md §3.
//! At most `--max-frames` frames are held (default 100 000); a PUT past it
//! answers 503. With `--store-file` they are kept in that file, sealed
//! under a key held only in memory (`Store::with_file`); it needs
//! `SLOT_LEN` bytes of disk for each frame held at once.
//! PATH holds the gateway's 32-byte X-Wing seed (§3.1), created with mode
//! 0600 when it does not exist; without it a new key is made for this run
//! only. The key id defaults to 1. The hash an offer carries for this
//! gateway (`keys_hash`) is printed at start.
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;
use std::time::Duration;

use zeconnect::crypto::{Entropy, OsEntropy};
use zeconnect::ohttp::{Gateway, keys_hash};

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(2)
}

fn load_seed(path: Option<&str>) -> [u8; 32] {
    let mut seed = [0u8; 32];
    let Some(path) = path else {
        OsEntropy.fill(&mut seed);
        return seed;
    };
    match std::fs::read(path) {
        Ok(b) => b.try_into().unwrap_or_else(|_| fail("the seed file must hold exactly 32 bytes")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            OsEntropy.fill(&mut seed);
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap_or_else(|e| fail(&format!("cannot create {path}: {e}")));
            f.write_all(&seed).and_then(|_| f.sync_all()).unwrap_or_else(|e| fail(&format!("cannot write {path}: {e}")));
            seed
        }
        Err(e) => fail(&format!("cannot read {path}: {e}")),
    }
}

fn main() {
    let mut addr = "127.0.0.1:8787".to_owned();
    let mut retention = zeconnect_mailbox::DEFAULT_RETENTION;
    let mut seed_file = None;
    let mut key_id = 1u8;
    let mut max_frames = 100_000usize;
    let mut store_file = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--retention-secs" => {
                let n: u64 = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&n| n > 0)
                    .unwrap_or_else(|| fail("--retention-secs needs a whole number of seconds above zero"));
                retention = Duration::from_secs(n);
            }
            "--seed-file" => seed_file = Some(args.next().unwrap_or_else(|| fail("--seed-file needs a path"))),
            "--store-file" => store_file = Some(args.next().unwrap_or_else(|| fail("--store-file needs a path"))),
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
    let store = match &store_file {
        None => zeconnect_mailbox::Store::new(max_frames, retention),
        Some(p) => zeconnect_mailbox::Store::with_file(std::path::Path::new(p), max_frames, retention)
            .unwrap_or_else(|e| fail(&format!("cannot open {p}: {e}"))),
    };
    eprintln!(
        "zeconnect-mailbox listening on {addr}, retention {} s, at most {max_frames} frames{}",
        retention.as_secs(),
        if store_file.is_some() { " in a file" } else { "" }
    );
    println!("keys_hash {hash}");
    let _ = std::io::stdout().flush();
    let limits = zeconnect_mailbox::http::LIMITS;
    let served = zeconnect_mailbox::serve(listener, limits, Arc::new(store), Arc::new(gateway));
    fail(&format!("serve {addr}: {served:?}"))
}
