#!/usr/bin/env bash
# README's Usage and access modules blocks in headless Chrome against a local mailbox and relay
# (web/e2e/src/main.rs), loading the package from its npm tarball. CHROME names the browser (default google-chrome).
set -euo pipefail
web="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mac_chrome="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
if [ -z "${CHROME:-}" ] && ! command -v google-chrome >/dev/null && [ -x "$mac_chrome" ]; then
  export CHROME="$mac_chrome"
fi
(cd "$web/../mailbox" && cargo build --locked --bin zeconnect-mailbox --bin zeconnect-ohttp-relay)
rm -rf "$web/target/e2e-pkg" "$web/target/e2e-npm"
"$web/tools/build.sh" "$web/target/e2e-pkg" --features dev-relay
# The page loads the package as a consumer gets it: packed by npm, unpacked,
# and named by an import map made from its package.json exports.
mkdir -p "$web/target/e2e-npm"
tgz="$(cd "$web/target/e2e-pkg" && npm pack --silent --pack-destination "$web/target/e2e-npm")"
tar -xzf "$web/target/e2e-npm/$tgz" -C "$web/target/e2e-npm"
node -e '
const p = JSON.parse(require("fs").readFileSync(process.argv[1] + "/package.json", "utf8"));
const imports = {};
for (const [k, v] of Object.entries(p.exports)) imports[k === "." ? p.name : p.name + k.slice(1)] = "/pkg/" + v.default.replace(/^\.\//, "");
process.stdout.write(JSON.stringify({ imports }));
' "$web/target/e2e-npm/package" > "$web/target/e2e-npm/importmap.json"
cargo run --locked --manifest-path "$web/e2e/Cargo.toml" -- \
  "$web/../mailbox/target/debug" "$web/target/e2e-npm/package" "$web/README.md" "$web/target/e2e-npm/importmap.json"
