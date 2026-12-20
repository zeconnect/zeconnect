#!/usr/bin/env bash
# test.sh: the demo's lanes. The demo wallet's tests in headless Chrome
# (failing unless every #[test] in wallet/tests ran), then the site built with
# --features dev-relay and clicked through by tools/e2e.py against a local
# mailbox and relay. Needs what web/tools/browser-test.sh needs, and python3.
set -euo pipefail
demo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CHROMEDRIVER="$(command -v "${CHROMEDRIVER:-chromedriver}")"
want="$(cat "$demo"/wallet/tests/*.rs | grep -cE '^\s*#\[test\]')"
log="$(mktemp)"; trap 'rm -f "$log"' EXIT
(cd "$demo/wallet" && CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner WASM_BINDGEN_USE_BROWSER=1 \
  WASM_BINDGEN_TEST_TIMEOUT="${WASM_BINDGEN_TEST_TIMEOUT:-180}" \
  cargo test --locked --target wasm32-unknown-unknown 2>&1) | tee "$log"
ran="$(awk '/^test result: ok\./ {n += $4} END {print n + 0}' "$log")"
echo "demo wallet: $ran tests passed in the browser, $want expected"
[ "$want" -gt 0 ] && [ "$ran" -eq "$want" ]
(cd "$demo/../../mailbox" && cargo build --locked --bin zeconnect-mailbox --bin zeconnect-ohttp-relay)
"$demo/tools/build.sh" "$demo/out" --features dev-relay >/dev/null
python3 "$demo/tools/e2e.py" "$demo/out" "$demo/../../mailbox/target/debug"
