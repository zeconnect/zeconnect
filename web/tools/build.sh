#!/usr/bin/env bash
# Builds the page-side package into web/pkg (or $1): zeconnect_web.js and
# zeconnect_web_bg.wasm (wasm-bindgen --target web), its TypeScript types,
# and mailbox.js beside them. Extra arguments go to cargo build, for
# example --features dev-relay for a local http:// mailbox.
#
# Needs the wasm32-unknown-unknown target and wasm-bindgen-cli at the
# version of wasm-bindgen in web/Cargo.lock.
set -euo pipefail
web="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$web/pkg}"; shift || true
want="$(awk '/^name = "wasm-bindgen"$/ {getline; gsub(/"/, "", $3); print $3}' "$web/Cargo.lock")"
command -v wasm-bindgen >/dev/null || { echo "build.sh: wasm-bindgen not found (cargo install --locked wasm-bindgen-cli@$want)" >&2; exit 1; }
have="$(wasm-bindgen --version | awk '{print $2}')"
[ "$have" = "$want" ] || { echo "wasm-bindgen $have; web/Cargo.lock has $want" >&2; exit 1; }
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path "$web/Cargo.toml" "$@"
mkdir -p "$out"
wasm-bindgen --target web --out-dir "$out" "$web/target/wasm32-unknown-unknown/release/zeconnect_web.wasm"
cp "$web/js/mailbox.js" "$out/"
