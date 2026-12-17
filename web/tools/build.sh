#!/usr/bin/env bash
# Builds the npm package @zeconnect/web into web/pkg (or $1):
# zeconnect_web.js and zeconnect_web_bg.wasm (wasm-bindgen --target web),
# mailbox.js, their TypeScript types, README.md, the licences and
# package.json, whose version is web/Cargo.toml's. Extra arguments go to
# cargo build, for example --features dev-relay for a local http:// mailbox.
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
cp "$web/js/mailbox.js" "$web/js/mailbox.d.ts" "$web/README.md" "$web/../LICENSE-MIT" "$web/../LICENSE-APACHE" "$out/"
version="$(awk -F'"' '/^version = / {print $2; exit}' "$web/Cargo.toml")"
cat > "$out/package.json" <<EOF
{
  "name": "@zeconnect/web",
  "version": "$version",
  "description": "The app side of zeconnect for a web page, as WebAssembly",
  "license": "MIT OR Apache-2.0",
  "type": "module",
  "exports": {
    ".": { "types": "./zeconnect_web.d.ts", "default": "./zeconnect_web.js" },
    "./mailbox": { "types": "./mailbox.d.ts", "default": "./mailbox.js" }
  },
  "files": [
    "zeconnect_web.js", "zeconnect_web.d.ts", "zeconnect_web_bg.wasm", "zeconnect_web_bg.wasm.d.ts",
    "mailbox.js", "mailbox.d.ts", "README.md", "LICENSE-MIT", "LICENSE-APACHE"
  ],
  "sideEffects": false
}
EOF
