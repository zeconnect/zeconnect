#!/usr/bin/env bash
# build.sh [OUT_DIR [cargo args]]: builds the demo site into OUT_DIR
# (default web/demo/out): the pages of web/demo/site, the app side as
# pkg/web (web/tools/build.sh), the demo wallet as pkg/wallet, and
# pkg/usage.js, the first js block under web/README.md's `## Usage`.
# Extra arguments go to both cargo builds, for example --features dev-relay
# for a local http:// mailbox.
set -euo pipefail
demo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
web="$demo/.."
out="${1:-$demo/out}"; shift || true
rm -rf "$out"
mkdir -p "$out/pkg/wallet"
"$web/tools/build.sh" "$out/pkg/web" "$@"
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path "$demo/wallet/Cargo.toml" "$@"
wasm-bindgen --target web --out-dir "$out/pkg/wallet" \
  "$demo/wallet/target/wasm32-unknown-unknown/release/zeconnect_demo_wallet.wasm"
awk '
  $0 == "## Usage" { at = 1; next }
  at && !open && $0 == "```js" { open = 1; next }
  open && $0 == "```" { exit }
  open { print }
' "$web/README.md" > "$out/pkg/usage.js"
grep -q "export async function pair" "$out/pkg/usage.js" || { echo "build.sh: README Usage block has no pair()" >&2; exit 1; }
cp -R "$demo/site/." "$out/"
echo "$out"
