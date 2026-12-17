#!/usr/bin/env bash
# browser-test.sh core|web: runs that crate's tests for wasm32-unknown-unknown
# in headless Chrome (wasm-bindgen-test-runner, WASM_BINDGEN_USE_BROWSER),
# then fails unless the browser ran every test it should:
#   core: every native test but tests/published_vectors.rs, which runs
#         cargo as a subprocess;
#   web:  every #[test] in web/tests (they run in a browser only).
# A test module that lacks the wasm_bindgen_test import compiles to no test
# on wasm32, so the count is what catches it. Needs wasm-bindgen-test-runner
# at the crate's wasm-bindgen version and chromedriver (CHROMEDRIVER).
set -euo pipefail
web="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for tool in wasm-bindgen-test-runner "${CHROMEDRIVER:-chromedriver}"; do
  command -v "$tool" >/dev/null || {
    echo "browser-test.sh: $tool not found (cargo install --locked wasm-bindgen-cli@<web/Cargo.lock's wasm-bindgen>; chromedriver matching Chrome, or CHROMEDRIVER)" >&2
    exit 1
  }
done
# Named, so the runner does not pick another WebDriver on PATH (macOS has
# safaridriver in /usr/bin).
export CHROMEDRIVER="$(command -v "${CHROMEDRIVER:-chromedriver}")"
terse() { cargo test --locked -q "$@" -- --list --format terse 2>/dev/null | grep -c ': test$' || true; }
case "${1:-}" in
  core)
    cd "$web/../core"
    all="$(terse)"; native_only="$(terse --test published_vectors)"
    want=$((all - native_only)) ;;
  web)
    cd "$web"
    want="$(cat tests/*.rs | grep -cE '^\s*#\[test\]')" ;;
  *) echo "usage: browser-test.sh core|web" >&2; exit 2 ;;
esac
log="$(mktemp)"; trap 'rm -f "$log"' EXIT
# The runner stops a test binary after WASM_BINDGEN_TEST_TIMEOUT seconds
# (default 20); core's library tests take about 25 s in a debug build.
CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner WASM_BINDGEN_USE_BROWSER=1 \
  WASM_BINDGEN_TEST_TIMEOUT="${WASM_BINDGEN_TEST_TIMEOUT:-180}" \
  cargo test --locked --target wasm32-unknown-unknown 2>&1 | tee "$log"
ran="$(awk '/^test result: ok\./ {n += $4} END {print n + 0}' "$log")"
echo "$1: $ran tests passed in the browser, $want expected"
[ "$want" -gt 0 ] && [ "$ran" -eq "$want" ]
