//! zeconnect-ct CASE
//!
//! Secret-independence check on the built binary (ctgrind method): run under
//! Valgrind memcheck, each case marks its secret inputs undefined
//! (VALGRIND_MAKE_MEM_UNDEFINED) and runs one operation; memcheck then
//! reports every conditional branch and every memory address computed from
//! a secret. Outputs that are public by protocol are marked defined before
//! they are used. Outside Valgrind the marks do nothing.
//!
//! Cases: xwing-encaps (the encapsulation seed secret), xwing-decaps (valid
//! ciphertext), xwing-decaps-reject (random ciphertext: ML-KEM implicit
//! rejection), xwing-keygen, aead-open, aead-open-bad-tag, hkdf, and two
//! controls that must be reported: control-branch (a branch on a secret
//! byte) and control-index (a table lookup by a secret byte).
//!
//! Coverage is the binary for the architecture the check runs on
//! (ct/tool/run.sh): on aarch64, libcrux-ml-kem's NEON backend and the HACL
//! X25519 of libcrux-curve25519 as compiled for aarch64. libcrux-ml-kem's
//! AVX2 (x86_64) and portable backends are not run on aarch64.
use std::ffi::c_void;
use std::hint::black_box;

use crabgrind::memcheck::{MemState, mark_memory};
use zeconnect::crypto::{self, Entropy, KemSecret};

struct Fixed(u8);
impl Entropy for Fixed {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_mul(167).wrapping_add(13);
            *b = self.0;
        }
    }
}

fn secret<T: ?Sized>(v: &T) {
    let _ = mark_memory(v as *const T as *const c_void, std::mem::size_of_val(v), MemState::Undefined);
}
fn public<T: ?Sized>(v: &T) {
    let _ = mark_memory(v as *const T as *const c_void, std::mem::size_of_val(v), MemState::Defined);
}

fn main() {
    let case = std::env::args().nth(1).unwrap_or_default();
    let (sk, pk) = crypto::kem_keygen(&mut Fixed(1));
    let seed = *sk.seed();
    match case.as_str() {
        "xwing-decaps" => {
            let (_, ct) = crypto::kem_encaps(&pk, &mut Fixed(2)).expect("encaps");
            let sk = KemSecret::from_seed(seed);
            secret(sk.seed());
            let ss = crypto::kem_decaps(&sk, &ct);
            public(&ss);
            black_box(ss.is_ok());
        }
        "xwing-decaps-reject" => {
            let mut ct = [0u8; crypto::KEM_CT_LEN];
            Fixed(3).fill(&mut ct);
            let sk = KemSecret::from_seed(seed);
            secret(sk.seed());
            let ss = crypto::kem_decaps(&sk, &ct);
            public(&ss);
            black_box(ss.is_ok());
        }
        "xwing-encaps" => {
            struct SecretFixed(Fixed);
            impl Entropy for SecretFixed {
                fn fill(&mut self, buf: &mut [u8]) {
                    self.0.fill(buf);
                    secret(buf);
                }
            }
            let r = crypto::kem_encaps(&pk, &mut SecretFixed(Fixed(2)));
            if let Ok((ss, ct)) = &r {
                public(&**ss);
                public(ct);
            }
            black_box(r.is_ok());
        }
        "xwing-keygen" => {
            let mut s = seed;
            secret(&s);
            let pk = crypto::kem_public(&s);
            public(&pk);
            black_box(pk[0]);
            s.fill(0);
        }
        "aead-open" | "aead-open-bad-tag" => {
            let key = [7u8; 32];
            let mut ct = crypto::seal(&key, 5, b"ad", &[9u8; 64]);
            if case == "aead-open-bad-tag" {
                let n = ct.len();
                ct[n - 1] ^= 1;
            }
            let k = key;
            secret(&k);
            let r = crypto::open(&k, 5, b"ad", &ct);
            // Whether the tag verified is public: the receiver acts on it.
            public(&r);
            if let Ok(pt) = &r {
                public(&pt[..]);
                black_box(pt.len());
            }
        }
        "hkdf" => {
            let ikm = [5u8; 32];
            secret(&ikm);
            let okm: [u8; 64] = crypto::hkdf(b"salt", &ikm, b"info");
            public(&okm);
            black_box(okm[0]);
        }
        "control-branch" => {
            let s = [0x42u8; 1];
            secret(&s);
            if black_box(s[0]) == 0x42 {
                black_box(1);
            }
        }
        "control-index" => {
            let table: Vec<u8> = (0..=255u8).map(|i| black_box(i.wrapping_mul(29))).collect();
            let s = [0x42u8; 1];
            secret(&s);
            let v = table[black_box(s[0]) as usize];
            public(&v);
            black_box(v);
        }
        _ => {
            eprintln!("usage: zeconnect-ct xwing-decaps|xwing-decaps-reject|xwing-keygen|aead-open|aead-open-bad-tag|hkdf|control-branch|control-index");
            std::process::exit(2);
        }
    }
}
