#!/usr/bin/env bash
# Runs every lane locally and prints a tally; exits non-zero when any lane fails.
#
#   ./ci.sh            tests, differential, model, constant time (Valgrind in
#                      Docker, ct/tool/run.sh), supply chain (deny, audit,
#                      vet against each crate's supply-chain/), a short fuzz pass
#   ./ci.sh --deploy   also mailbox/deploy/build.sh and test.sh (Docker, ~10 min)
#   ./ci.sh --mutants  also cargo-mutants on core (~25 min), mailbox
#                      (~2 min), tls-front (~1 min) and ffi (~2 min); fails on any surviving mutant not excluded,
#                      with its reason, in <crate>/.cargo/mutants.toml
#   FUZZ_SECS=300 ./ci.sh   longer fuzz pass per target (default 30)
#   CI_LANES='^test-' ./ci.sh   only the lanes whose name matches the regex;
#                      a regex matching no lane fails
#   NIGHTLY=nightly-2026-11-25  toolchain for the fuzz lanes (default nightly)
#
# Each lane runs even when an earlier one failed; its output goes to
# target/ci/<lane>.log and the tally names the log of each failure.
set -u
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root"
logs="$root/target/ci"; rm -rf "$logs"; mkdir -p "$logs"
FUZZ_SECS="${FUZZ_SECS:-30}"
NIGHTLY="${NIGHTLY:-nightly}"
CI_LANES="${CI_LANES:-}"
deploy=0; mutants=0
for a in "$@"; do
  case "$a" in
    --deploy) deploy=1 ;;
    --mutants) mutants=1 ;;
    *) echo "usage: ./ci.sh [--deploy] [--mutants]" >&2; exit 2 ;;
  esac
done
pass=(); fail=()

lane() { # lane NAME CMD...
  local name="$1"; shift
  if [ -n "$CI_LANES" ] && ! [[ "$name" =~ $CI_LANES ]]; then return 0; fi
  printf '%-34s ' "$name"
  local t0=$SECONDS
  if ( "$@" ) > "$logs/$name.log" 2>&1; then
    pass+=("$name"); echo "ok    $((SECONDS - t0))s"
  else
    fail+=("$name"); echo "FAIL  $((SECONDS - t0))s  $logs/$name.log"
    [ -n "${GITHUB_ACTIONS:-}" ] && { echo "::group::$name.log"; cat "$logs/$name.log"; echo "::endgroup::"; }
  fi
  return 0
}

for c in core ffi mailbox tls-front; do
  lane "test-$c" bash -c "cd $c && cargo test --locked"
done
lane "test-core-dev-relay" bash -c "cd core && cargo test --locked --features dev-relay"
# The wallet package's tests load ffi/target/debug/libzeconnect_ffi.dylib
# (test/support.dart): macOS only. Its Dart binding (lib/src/ffi) is generated,
# not tracked: build-native.sh package writes it and the host library.
lane "test-wallet" bash -c "ffi/tools/build-native.sh package && \
  (cd mailbox && cargo build --locked --bin zeconnect-mailbox --bin zeconnect-ohttp-relay) && cd dart/zeconnect_wallet && flutter test"
lane "diff-rust-python" diff/run.sh 64
lane "proverif-model" model/run.sh
lane "constant-time-valgrind" ct/tool/run.sh
for c in core ffi mailbox tls-front ct; do
  lane "deny-$c" bash -c "cd $c && cargo deny --config ../deny.toml check"
  lane "audit-$c" bash -c "cd $c && cargo audit -q"
  lane "vet-$c" bash -c "cd $c && cargo vet --locked"
done

fuzz() { # fuzz DIR TARGET
  mkdir -p "$1/corpus/$2"
  local seeds=(); [ -d "$1/seeds/$2" ] && seeds=("$1/seeds/$2")
  (cd "$1" && cargo "+$NIGHTLY" fuzz run -O "$2" "corpus/$2" "${seeds[@]#$1/}" -- -max_total_time="$FUZZ_SECS")
}
# Every target in fuzz_targets/ runs; a new one cannot be left out.
for f in core/fuzz/fuzz_targets/*.rs; do
  t="$(basename "$f" .rs)"
  lane "fuzz-core-$t" fuzz core/fuzz "$t"
done
for f in mailbox/fuzz/fuzz_targets/*.rs; do
  t="$(basename "$f" .rs)"
  lane "fuzz-mailbox-$t" fuzz mailbox/fuzz "$t"
done

if [ "$mutants" = 1 ]; then
  lane "mutants-core" bash -c "cd core && cargo mutants -j 4 --timeout 120 -o '$logs/mutants'"
  lane "mutants-mailbox" bash -c "cd mailbox && cargo mutants -j 4 --timeout 60 -o '$logs/mutants-mailbox'"
  lane "mutants-tls-front" bash -c "cd tls-front && cargo mutants -j 4 --timeout 60 -o '$logs/mutants-tls-front'"
  lane "mutants-ffi" bash -c "cd ffi && cargo mutants -j 4 --timeout 120 -o '$logs/mutants-ffi'"
fi
if [ "$deploy" = 1 ]; then
  lane "deploy-build" mailbox/deploy/build.sh
  lane "deploy-test" mailbox/deploy/test.sh
fi

echo "${#pass[@]} passed, ${#fail[@]} failed"
if [ $(( ${#pass[@]} + ${#fail[@]} )) -eq 0 ]; then echo "no lane matches CI_LANES='$CI_LANES'"; exit 1; fi
[ "$deploy" = 1 ] || echo "not run: deploy-build, deploy-test (./ci.sh --deploy)"
[ "$mutants" = 1 ] || echo "not run: mutants-core, mutants-mailbox, mutants-tls-front, mutants-ffi (./ci.sh --mutants)"
for f in ${fail[@]+"${fail[@]}"}; do echo "  FAIL $f: $logs/$f.log"; done
[ "${#fail[@]}" -eq 0 ]
