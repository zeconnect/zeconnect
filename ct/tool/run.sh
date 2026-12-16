#!/usr/bin/env bash
# Runs every zeconnect-ct case under Valgrind memcheck in a native-arch
# Linux container (aarch64 on Apple silicon: the phones' architecture and
# libcrux's NEON code path), on a release build with debug info and
# `--cfg valgrind_ct_test`, which turns on libcrux's own declassification of
# values that are public by design (libcrux-secrets mem_requests.rs).
#
#   ct/tool/run.sh
#
# A case passes when every report lies at one of the ALLOWED source lines;
# each control must be reported. Exits non-zero otherwise. Only the host's
# architecture is checked: on Apple silicon, aarch64 (libcrux-ml-kem's NEON
# backend); its AVX2 (x86_64) and portable backends are not run there.
#
# ALLOWED, with why the branch is on public data:
#   libcrux-ml-kem 0.0.12 src/vector/neon.rs:204 and :208 — rej_sample, the
#     rejection sampling of matrix A from rho (FIPS 203 Algorithm 7,
#     SampleNTT); rho is part of the public key. Secret polynomials come
#     from SamplePolyCBD, which has no rejection.
#   libcrux-ecdh 0.0.10 src/hacl/curve25519.rs:14 — the match on HACL's
#     X25519 result flag, false only for an all-zero shared secret, i.e. a
#     small-order public key (RFC 7748 §6.1); a property of the public input.
set -euo pipefail
RUST_VERSION="${RUST_VERSION:-1.98.1}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
# One build cache per lockfile and toolchain: a cache built from another
# lockfile once compiled bindgen against the wrong syn.
cache="zeconnect-ct-target-$(cat "$root/ct/Cargo.lock" <(echo "$RUST_VERSION") | shasum -a 256 | cut -c1-12)"
# The toolchain image with Valgrind and libclang, built once per Rust version
# and reused: `docker rmi zeconnect-ct:$RUST_VERSION` rebuilds it. A mirror
# mid-sync answers 404 for a while and a connection can stall: three
# attempts, 30 s apart, each dropping a connection idle for 5 min.
image="zeconnect-ct:$RUST_VERSION"
if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker build -q -t "$image" - >/dev/null <<EOF
FROM rust:$RUST_VERSION-trixie
RUN for i in 1 2 3; do \
      apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update -qq \
      && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 \
         -o Acquire::https::Timeout=300 install -y -qq valgrind libclang-dev \
      && exit 0; \
      [ "\$i" = 3 ] && exit 1; sleep 30; \
    done
EOF
fi
docker run --rm -v "$root:/src:ro" -v "$cache:/target" -v zeconnect-ct-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -e CARGO_PROFILE_RELEASE_DEBUG=2 -e RUSTFLAGS="--cfg valgrind_ct_test" \
  "$image" bash -c '
set -euo pipefail
echo "$(valgrind --version), $(uname -m)"
cd /src/ct && cargo build -q --release --locked
B=/target/release/zeconnect-ct
[ -x "$B" ] || { echo "FAIL: no binary"; exit 1; }
# crate-version/path:line, so a same-named file elsewhere is not allowed
ALLOWED="libcrux-ml-kem-0.0.12/src/vector/neon.rs:204 libcrux-ml-kem-0.0.12/src/vector/neon.rs:208 libcrux-ecdh-0.0.10/src/hacl/curve25519.rs:14"
fail=0
for c in control-branch control-index xwing-encaps xwing-decaps xwing-decaps-reject xwing-keygen aead-open aead-open-bad-tag hkdf; do
  valgrind -q --error-limit=no --num-callers=40 --fullpath-after= "$B" "$c" 2> "/tmp/$c.vg" || true
  n=$(grep -c -E "Conditional jump or move depends on uninitialised|Use of uninitialised value" "/tmp/$c.vg" || true)
  # innermost frame of each report outside core/std/alloc, as
  # crate-version/path:line (registry crates) or /src/... (this tree)
  locs=$(awk "/Conditional jump|Use of uninitialised/{r=1; next}
    r && /\\(.*\\.rs:[0-9]+\\)/ { if (\$0 !~ /\\/(core|std|alloc)\\//) { match(\$0, /\\([^()]+\\.rs:[0-9]+\\)/); p = substr(\$0, RSTART + 1, RLENGTH - 2); sub(/.*\\/registry\\/src\\/[^\\/]+\\//, \"\", p); print p; r=0 } }
    /^==[0-9]+== \$/{r=0}" "/tmp/$c.vg" | sort | uniq -c | sort -rn)
  other=$(printf "%s\n" "$locs" | awk -v ok="$ALLOWED" "BEGIN{split(ok,a,\" \"); for(i in a) A[a[i]]=1} NF==2 && !(\$2 in A)")
  case "$c" in
    control-*)
      if [ "$n" -gt 0 ]; then echo "ok   $c: reported ($n)"; else echo "FAIL $c: not reported"; fail=1; fi ;;
    *)
      if [ -z "$other" ]; then
        echo "ok   $c: $n report(s), all at allowed lines$( [ "$n" -gt 0 ] && printf " (%s)" "$(printf "%s\n" "$locs" | tr -s " " | tr "\n" ";")")"
      else
        echo "FAIL $c: $n report(s), outside the allowed lines:"; printf "%s\n" "$other"; fail=1
      fi ;;
  esac
done
exit $fail
'
