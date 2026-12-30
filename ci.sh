#!/usr/bin/env bash
# Runs every lane locally and prints a tally; exits non-zero when any lane fails.
#
#   ./ci.sh            tests, the browser lanes (wasm32 build, core and web
#                      tests and web/README's Usage and access modules
#                      blocks in headless Chrome),
#                      differential, model, constant time (Valgrind in
#                      Docker, ct/tool/run.sh), supply chain (deny, audit,
#                      vet against each crate's supply-chain/), the cargo-mutants
#                      exclusions, a short fuzz pass
#   ./ci.sh --deploy   also mailbox/deploy/build.sh and test.sh (Docker, ~10 min)
#   ./ci.sh --mutants  also cargo-mutants on core (1600 mutants, ~6.4 s each at
#                      -j 2: ~2.8 h, run as MUTANTS_CORE_SHARDS lanes of ~43 min),
#                      mailbox (~2 min), tls-front (~1 min) and ffi (~2 min); fails
#                      on any surviving mutant not excluded, with its reason, in
#                      <crate>/.cargo/mutants.toml
#   MUTANTS_JOBS=4 ./ci.sh --mutants   cargo-mutants -j (default 4)
#   MUTANTS_CORE_SHARDS=4 ./ci.sh --mutants   core's mutants are split
#                      round-robin into this many lanes, mutants-core-<k>of<N>
#                      (default 4); together they test every core mutant
#   FUZZ_SECS=300 ./ci.sh   longer fuzz pass per target (default 30)
#   CI_LANES='^test-' ./ci.sh   only the lanes whose name matches the regex;
#                      a regex matching no lane fails
#   NIGHTLY=nightly-2026-11-25  toolchain for the fuzz lanes (default nightly)
#   LANE_SECS=1800 ./ci.sh   time limit per lane; a lane past it is killed and
#                      fails as TIMEOUT (lane_secs sets the longer ones)
#   FUZZ_JOBS=4 ./ci.sh      fuzz lanes run at once (default 4; 1 runs them in turn)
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
FUZZ_JOBS="${FUZZ_JOBS:-4}"
[[ "$FUZZ_JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "FUZZ_JOBS must be a positive integer" >&2; exit 2; }

lane_secs() { # the fuzz lanes build first; a mutants-core shard of 400 takes ~43 min at -j 2
  case "$1" in
    fuzz-*) echo $((FUZZ_SECS + 1800)) ;;
    native-release) echo 5400 ;;
    mutants-*) echo 7200 ;;
    *) echo "$LANE_SECS" ;;
  esac
}

# Every lane has a time limit: past it, the lane and everything it started are
# killed and it fails as TIMEOUT. LANE_SECS (default 1800 s) unless lane_secs
# names a longer one. cargo drops a download that stalls for 5 min and retries.
LANE_SECS="${LANE_SECS:-1800}"
export CARGO_NET_RETRY="${CARGO_NET_RETRY:-5}" CARGO_HTTP_TIMEOUT="${CARGO_HTTP_TIMEOUT:-300}"
cur=""
# tree PID: PID and every process under it, children first.
tree() {
  local c
  for c in $(ps -A -o pid= -o ppid= | awk -v p="$1" '$2 == p {print $1}'); do tree "$c"; done
  echo "$1"
}
# bounded SECS CMD...: past SECS, CMD and every process under it get TERM,
# then KILL 10 s later, and the status is 124. The watchdog polls, so it ends
# with the lane and leaves nothing behind. CMD is a program, not a shell
# function: bash starts a background command with SIGINT and SIGQUIT
# ignored, and perl puts them back before it runs CMD, so a lane's own
# processes can still be stopped by them.
bounded() {
  local secs="$1"; shift
  local fired; fired="$(mktemp)"; rm -f "$fired"
  perl -e '$SIG{INT} = $SIG{QUIT} = "DEFAULT"; exec {$ARGV[0]} @ARGV or die "cannot run $ARGV[0]: $!\n"' "$@" &
  cur=$!
  (
    end=$((SECONDS + secs))
    while kill -0 "$cur" 2>/dev/null; do
      if [ "$SECONDS" -ge "$end" ]; then
        : > "$fired"; pids="$(tree "$cur")"
        kill -TERM $pids 2>/dev/null
        for _ in $(seq 20); do kill -0 $pids 2>/dev/null || exit 0; sleep 0.5; done
        kill -KILL $pids $(tree "$cur") 2>/dev/null; exit 0
      fi
      sleep 0.5
    done
  ) &
  local dog=$!
  wait "$cur"; local rc=$?
  wait "$dog"
  cur=""
  if [ -e "$fired" ]; then rm -f "$fired"; return 124; fi
  return "$rc"
}
# group_rest: every process under ci.sh, and every process of its process
# group that has lost its parent (a lane's, once the lane's first process was
# stopped). Other members of the group keep a living parent and are left alone.
group_rest() {
  local g
  g="$(ps -o pgid= -p $$ | tr -d ' ')"
  tree $$ | grep -vx "$$"
  ps -A -o pid= -o ppid= -o pgid= | awk -v g="$g" '$3 == g && $2 == 1 {print $1}'
}
# On Ctrl-C or a TERM sent to ci.sh, every process the lane started is
# stopped, wherever it now hangs in the process tree.
trap 'kill -TERM $([ -n "$cur" ] && tree "$cur") $(group_rest) 2>/dev/null; exit 130' INT TERM

lane() { # lane NAME CMD...
  local name="$1"; shift
  if [ -n "$CI_LANES" ] && ! [[ "$name" =~ $CI_LANES ]]; then return 0; fi
  printf '%-34s ' "$name"
  local t0=$SECONDS secs rc
  secs="$(lane_secs "$name")"
  bounded "$secs" "$@" > "$logs/$name.log" 2>&1; rc=$?
  if [ "$rc" -eq 0 ]; then
    pass+=("$name"); echo "ok    $((SECONDS - t0))s"
  else
    fail+=("$name")
    if [ "$rc" -eq 124 ]; then
      echo "lane killed: no result within ${secs}s" >> "$logs/$name.log"
      echo "TIMEOUT $((SECONDS - t0))s  $logs/$name.log"
    else
      echo "FAIL  $((SECONDS - t0))s  $logs/$name.log"
    fi
    [ -n "${GITHUB_ACTIONS:-}" ] && { echo "::group::$name.log"; cat "$logs/$name.log"; echo "::endgroup::"; }
  fi
  return 0
}

for c in core ffi mailbox tls-front; do
  lane "test-$c" bash -c "cd $c && cargo test --locked"
done
lane "test-core-dev-relay" bash -c "cd core && cargo test --locked --features dev-relay"
# The deploy kit's scripts and the release build's directory, with stand-ins
# for the tools they call: no Docker, network, server or build.
lane "test-deploy-kit" mailbox/deploy/kit-test.sh
lane "test-build-root" ffi/tools/build-root-test.sh
lane "test-zip-drafts" python3 tools/test_zip_drafts.py
# Browser lanes: wasm32-unknown-unknown, wasm-bindgen-cli at web/Cargo.lock's
# wasm-bindgen, chromedriver (CHROMEDRIVER) and Chrome (CHROME, for e2e).
lane "wasm-build" bash -c "cd core && cargo build --locked --target wasm32-unknown-unknown && \
  cd ../web && cargo build --locked --release --target wasm32-unknown-unknown"
lane "browser-core" web/tools/browser-test.sh core
lane "browser-web" web/tools/browser-test.sh web
lane "browser-e2e" web/tools/e2e.sh
lane "browser-types" web/tools/types-test.sh
for c in core ffi mailbox tls-front; do
  lane "clippy-$c" bash -c "cd $c && cargo clippy --all-targets --locked -- -D warnings"
done
lane "clippy-web" bash -c "cd web && cargo clippy --all-targets --locked --target wasm32-unknown-unknown -- -D warnings"
lane "clippy-web-e2e" bash -c "cd web/e2e && cargo clippy --all-targets --locked -- -D warnings"
# The wallet package's tests load ffi/target/debug/libzeconnect_ffi.dylib
# (test/support.dart): macOS only. Its Dart binding (lib/src/ffi) is generated
# and committed: build-native.sh package writes it and the host library, and
# the lane fails when the committed binding is not the one these sources make.
lane "test-wallet" bash -c "ffi/tools/build-native.sh package && \
  git diff --exit-code -- dart/zeconnect_wallet/lib/src/ffi/zeconnect_ffi.dart && \
  (cd mailbox && cargo build --locked --bin zeconnect-mailbox --bin zeconnect-ohttp-relay) && cd dart/zeconnect_wallet && flutter test"
# The libraries a wallet downloads (macOS: Xcode, the Android NDK, rustup
# targets for every ABI, iOS slice and desktop): built, checked, packed, and
# compared with dart/zeconnect_wallet/native when that pins these sources and
# this toolchain (build-native.sh release-check).
lane "native-release" ffi/tools/build-native.sh release-check
lane "diff-rust-python" diff/run.sh 64
lane "proverif-model" model/run.sh
lane "constant-time-valgrind" ct/tool/run.sh
for c in core ffi mailbox tls-front ct web; do
  lane "deny-$c" bash -c "cd $c && cargo deny --config ../deny.toml check"
  lane "audit-$c" bash -c "cd $c && cargo audit -q"
  lane "vet-$c" bash -c "cd $c && cargo vet --locked"
done
# A line that moves leaves its cargo-mutants exclusion matching nothing.
for c in core mailbox tls-front ffi; do
  lane "skips-$c" python3 tools/mutants_skips.py "$c"
done

# plane NAME CMD...: lane, in the background, with at most FUZZ_JOBS running;
# plane_wait waits for them all, then prints each one's line in the order
# they were started and adds it to pass or fail.
pdir="$(mktemp -d)"; started=()
plane() {
  local name="$1"
  if [ -n "$CI_LANES" ] && ! [[ "$name" =~ $CI_LANES ]]; then return 0; fi
  while [ "$(jobs -rp | wc -l)" -ge "$FUZZ_JOBS" ]; do sleep 1; done
  started+=("$name")
  ( pass=(); fail=(); lane "$@" > "$pdir/$name.line"
    [ ${#pass[@]} -eq 1 ] && : > "$pdir/$name.ok" ) &
}
plane_wait() {
  wait
  local n
  for n in ${started[@]+"${started[@]}"}; do
    cat "$pdir/$n.line"
    if [ -e "$pdir/$n.ok" ]; then pass+=("$n"); else fail+=("$n"); fi
  done
  started=(); rm -rf "$pdir"
}

export NIGHTLY FUZZ_SECS
# fuzz DIR TARGET, as a program: a lane runs a command, not a shell function.
fuzz=(bash -c 'mkdir -p "$1/corpus/$2"
  seeds=(); [ -d "$1/seeds/$2" ] && seeds=("seeds/$2")
  cd "$1" && cargo "+$NIGHTLY" fuzz run -O "$2" "corpus/$2" "${seeds[@]}" -- -max_total_time="$FUZZ_SECS"' fuzz)
# Every target in fuzz_targets/ runs; a new one cannot be left out.
for f in core/fuzz/fuzz_targets/*.rs; do
  t="$(basename "$f" .rs)"
  plane "fuzz-core-$t" "${fuzz[@]}" core/fuzz "$t"
done
for f in mailbox/fuzz/fuzz_targets/*.rs; do
  t="$(basename "$f" .rs)"
  plane "fuzz-mailbox-$t" "${fuzz[@]}" mailbox/fuzz "$t"
done
plane_wait

# mutate CRATE TIMEOUT OUT: cargo-mutants exits 3 when any mutant timed out,
# ahead of 2 for a missed one (cargo-mutants 27.1.0 src/outcome.rs
# exit_code), so the lane reads missed.txt: it passes on 0, or on 3 with no
# missed mutant. A timed-out mutant made the tests hang and is listed.
# The build copies live in the lane's own TMPDIR, which no cleaner of the
# system temp folder reaches. An unviable mutant is one rustc refused ("could
# not compile"); any other failure to build means the copies broke, not the
# mutant, and fails the lane.
# Arguments after OUT go to cargo mutants (a shard). tools/mutants_skips.py
# first refuses an exclude_re entry that matches no mutant.
MUTANTS_JOBS="${MUTANTS_JOBS:-4}"; MUTANTS_CORE_SHARDS="${MUTANTS_CORE_SHARDS:-4}"
[[ "$MUTANTS_JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "MUTANTS_JOBS must be a positive integer" >&2; exit 2; }
[[ "$MUTANTS_CORE_SHARDS" =~ ^[1-9][0-9]*$ ]] || { echo "MUTANTS_CORE_SHARDS must be a positive integer" >&2; exit 2; }
export MUTANTS_JOBS
mutate=(bash -c 'python3 tools/mutants_skips.py "$1" || exit 1
  mkdir -p "$3/tmp" && cd "$1" &&
  { TMPDIR="$3/tmp" cargo mutants -j "$MUTANTS_JOBS" --timeout "$2" -o "$3" "${@:4}"; rc=$?; }
  m="$3/mutants.out"
  [ -s "$m/timeout.txt" ] && { echo "timed out (tests hang under the mutant):"; cat "$m/timeout.txt"; }
  python3 - "$m" <<"PY" || exit 1
import json, os, sys
m = sys.argv[1]
broke = [x["log_path"] for x in json.load(open(os.path.join(m, "outcomes.json")))["outcomes"]
         if x["summary"] == "Unviable"
         and "error: could not compile" not in open(os.path.join(m, x["log_path"])).read()]
if broke:
    print(f"{len(broke)} unviable mutants rustc did not refuse: the build copies broke, e.g. {broke[0]}")
    sys.exit(1)
PY
  [ "$rc" -eq 0 ] || { [ "$rc" -eq 3 ] && [ -f "$m/missed.txt" ] && [ ! -s "$m/missed.txt" ]; }' mutants)
if [ "$mutants" = 1 ]; then
  # round-robin: shard k takes mutants k, k+N, k+2N, ... of `cargo mutants --list`,
  # so each shard holds a like mix of files and the shards together hold them all.
  for k in $(seq 1 "$MUTANTS_CORE_SHARDS"); do
    lane "mutants-core-${k}of$MUTANTS_CORE_SHARDS" "${mutate[@]}" core 120 "$logs/mutants-core-${k}of$MUTANTS_CORE_SHARDS" \
      --sharding round-robin --shard "$((k - 1))/$MUTANTS_CORE_SHARDS"
  done
  lane "mutants-mailbox" "${mutate[@]}" mailbox 60 "$logs/mutants-mailbox"
  lane "mutants-tls-front" "${mutate[@]}" tls-front 60 "$logs/mutants-tls-front"
  lane "mutants-ffi" "${mutate[@]}" ffi 120 "$logs/mutants-ffi"
  # the relay's 64 gateway calls held past a connection's lifetime (~130 s)
  lane "relay-lifetime" bash -c 'cd mailbox && cargo test --locked --test relay -- --ignored'
fi
if [ "$deploy" = 1 ]; then
  lane "deploy-build" mailbox/deploy/build.sh
  lane "deploy-test" mailbox/deploy/test.sh
fi

echo "${#pass[@]} passed, ${#fail[@]} failed"
if [ $(( ${#pass[@]} + ${#fail[@]} )) -eq 0 ]; then echo "no lane matches CI_LANES='$CI_LANES'"; exit 1; fi
[ "$deploy" = 1 ] || echo "not run: deploy-build, deploy-test (./ci.sh --deploy)"
[ "$mutants" = 1 ] || echo "not run: mutants-core-*, mutants-mailbox, mutants-tls-front, mutants-ffi, relay-lifetime (./ci.sh --mutants)"
for f in ${fail[@]+"${fail[@]}"}; do echo "  FAIL $f: $logs/$f.log"; done
[ "${#fail[@]}" -eq 0 ]
