//! Saving a session leaves no copy of its secrets in freed heap memory.
//! This binary's allocator copies every block freed while armed into a log,
//! which is then searched for the root key (state bytes 7..39: version,
//! role, revoked, the u32 epoch, then the root; session.rs write_cur).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use zeconnect::crypto::{Entropy, sha256};
use zeconnect::handshake::{AppPairing, WalletPairing};
use zeconnect::messages::{AppHello, CAP_MULTI_RECIPIENT, Network, WalletHello};
use zeconnect::offer::Route;

const LOG_LEN: usize = 1 << 20;
static ARMED: AtomicBool = AtomicBool::new(false);
static USED: AtomicUsize = AtomicUsize::new(0);
static mut LOG: [u8; LOG_LEN] = [0; LOG_LEN];

struct Logging;

unsafe impl GlobalAlloc for Logging {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            let at = USED.fetch_add(l.size(), Ordering::SeqCst);
            if at + l.size() <= LOG_LEN {
                unsafe { std::ptr::copy_nonoverlapping(p, (&raw mut LOG).cast::<u8>().add(at), l.size()) };
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Logging = Logging;

/// Runs `f` with freed blocks logged; returns its value and whether any
/// freed block held `secret` (read after `f`'s value is dropped by the caller).
fn freed_during<T>(f: impl FnOnce() -> T) -> T {
    USED.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let v = f();
    ARMED.store(false, Ordering::SeqCst);
    v
}

fn log_holds(secret: &[u8]) -> bool {
    let used = USED.load(Ordering::SeqCst).min(LOG_LEN);
    let log = unsafe { std::slice::from_raw_parts((&raw const LOG).cast::<u8>(), used) };
    log.windows(secret.len()).any(|w| w == secret)
}

struct Seeded([u8; 32], u64);
impl Entropy for Seeded {
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let b = sha256(&[&self.0, &self.1.to_be_bytes()]);
            self.1 += 1;
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
    }
}

#[test]
fn saving_a_session_frees_no_copy_of_its_root_key() {
    let route = Route { relay: "https://relay.example".into(), ohttp_relay: "https://o.example/g".into(), keys_hash: [5; 32] };
    let now = 1_800_000_000;
    let (mut ra, mut rw) = (Seeded([1; 32], 0), Seeded([2; 32], 0));
    let (mut app, m0) = AppPairing::new(&route, AppHello { app_name: "A".into(), max_zat: 100_000_000 }, now, 120, &mut ra).unwrap();
    let wh = WalletHello { wallet_name: "W".into(), network: Network::Test, caps: CAP_MULTI_RECIPIENT, max_payments: 0 };
    let mut w = WalletPairing::from_offer_text(&app.offer_text().unwrap(), now, wh).unwrap();
    let m1 = w.on_msg0(&m0.frame, now, &mut rw).unwrap();
    let (paired, _) = app.on_msg1(&m1.frame, now, &mut ra).unwrap();

    let state = paired.session.to_bytes().unwrap();
    let root: Vec<u8> = state[7..39].to_vec();
    assert_eq!(&state[3..7], &[0, 0, 0, 0], "epoch 0 precedes the root");
    drop(state);

    // control: a plain Vec that grows past a secret frees a copy of it
    freed_during(|| {
        let mut v = Vec::with_capacity(8);
        v.extend_from_slice(&root);
        v.extend_from_slice(&[0u8; 512]);
        zeroize::Zeroize::zeroize(&mut v);
    });
    assert!(log_holds(&root), "the log sees a copy a growing Vec frees");

    freed_during(|| drop(paired.session.to_bytes().unwrap()));
    assert!(USED.load(Ordering::SeqCst) > 0, "to_bytes freed blocks, so the search had something to read");
    assert!(!log_holds(&root), "a freed block held the root key");
}
