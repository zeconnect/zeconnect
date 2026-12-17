#!/usr/bin/env bash
# Type-checks tests/types/consumer.ts against the npm package as a consumer
# installs it (build.sh, npm pack, unpacked into node_modules), and requires
# tests/types/refused.ts to fail. TYPESCRIPT names the compiler version.
set -euo pipefail
web="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ts="${TYPESCRIPT:-5.9.3}"
work="$web/target/types-test"
rm -rf "$work"; mkdir -p "$work/node_modules/@zeconnect"
"$web/tools/build.sh" "$work/pkg"
tgz="$(cd "$work/pkg" && npm pack --silent --pack-destination "$work")"
tar -xzf "$work/$tgz" -C "$work"
mv "$work/package" "$work/node_modules/@zeconnect/web"
cp "$web/tests/types/consumer.ts" "$web/tests/types/refused.ts" "$work/"
tsc() { (cd "$work" && npx --yes -p "typescript@$ts" tsc --target es2022 --module esnext \
  --moduleResolution bundler --strict --noEmit --lib esnext,dom "$@"); }
tsc consumer.ts
echo "consumer.ts: types check"
if out="$(tsc refused.ts 2>&1)"; then echo "refused.ts type-checked; it must not" >&2; exit 1; fi
grep -q "TS2322" <<<"$out" || { echo "refused.ts failed for another reason:" >&2; echo "$out" >&2; exit 1; }
echo "refused.ts: refused (TS2322)"
