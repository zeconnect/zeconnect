#!/usr/bin/env bash
# README's Usage block in headless Chrome against a local mailbox and relay
# (web/e2e/src/main.rs). CHROME names the browser (default google-chrome).
set -euo pipefail
web="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mac_chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if [ -z "${CHROME:-}" ] && ! command -v google-chrome >/dev/null && [ -x "$mac_chrome" ]; then
  export CHROME="$mac_chrome"
fi
(cd "$web/../mailbox" && cargo build --locked --bin zeconnect-mailbox --bin zeconnect-ohttp-relay)
"$web/tools/build.sh" "$web/target/e2e-pkg" --features dev-relay
cargo run --locked --manifest-path "$web/e2e/Cargo.toml" -- \
  "$web/../mailbox/target/debug" "$web/target/e2e-pkg" "$web/README.md"
