#!/usr/bin/env bash
# Builds this example as a desktop app for the system it runs on, with the
# library in ZECONNECT_NATIVE_DIR or the pinned download, and runs
# lib/desktop_check.dart from the built bundle: a pairing and one request
# over a mailbox.
#
#   desktop_check.sh <macos|linux|windows> [release|profile|debug]
#
# CHECK_RELAY and CHECK_OHTTP_RELAY are the mailbox's https URLs; the hash of
# its keys is computed from the keys it serves (CONNECT §3.1) unless
# CHECK_KEYS_HASH gives it. A release library refuses http URLs. CHECK_ABI,
# when set, is the system and processor the app must run as (windows_arm64).
# Linux needs a display (`xvfb-run -a`).
set -euo pipefail
system="${1:?macos, linux or windows}" mode="${2:-release}"
: "${CHECK_RELAY:?}" "${CHECK_OHTTP_RELAY:?}"
cd "$(dirname "$0")/.."
sha256() { if command -v sha256sum > /dev/null; then sha256sum; else shasum -a 256; fi; }
if [ -z "${CHECK_KEYS_HASH:-}" ]; then
  keys="$(mktemp)"
  curl -fsS --max-time 60 -o "$keys" "${CHECK_RELAY%/}/.well-known/ohttp-gateway"
  CHECK_KEYS_HASH="$({ printf 'zeconnect/v1/ohttp-keys'; cat "$keys"; } | sha256 | cut -d' ' -f1)"
  rm -f "$keys"
fi
# Git Bash rewrites arguments that look like paths: not these.
MSYS2_ARG_CONV_EXCL=--dart-define flutter build "$system" "--$mode" -t lib/desktop_check.dart \
  --dart-define=CHECK_RELAY="$CHECK_RELAY" \
  --dart-define=CHECK_OHTTP_RELAY="$CHECK_OHTTP_RELAY" \
  --dart-define=CHECK_KEYS_HASH="$CHECK_KEYS_HASH"
name=zeconnect_wallet_example
dir="$(tr '[:lower:]' '[:upper:]' <<< "${mode:0:1}")${mode:1}"
case "$system" in
  macos) app="build/macos/Build/Products/$dir/$name.app/Contents/MacOS/$name" ;;
  linux) app="$(echo build/linux/*/"$mode"/bundle/$name)" ;;
  windows) app="$(echo build/windows/*/runner/"$dir"/$name.exe)" ;;
  *) echo "no system $system" >&2; exit 2 ;;
esac
result="$PWD/build/desktop_check.txt"
rm -f "$result"
if [ "$system" = windows ]; then
  CHECK_RESULT_FILE="$(cygpath -w "$result")" "./$app" || true
elif [ "$system" = macos ]; then
  # The sandboxed app may write nowhere else, so its line is read from stdout.
  "./$app" | tee "$result" || true
else
  CHECK_RESULT_FILE="$result" "./$app" || true
fi
[ -s "$result" ] || { echo "$app wrote no result" >&2; exit 1; }
cat "$result"
grep -q '^desktop check: ok ' "$result"
[ -z "${CHECK_ABI:-}" ] || grep -q " $CHECK_ABI," "$result" || {
  echo "the app does not run as $CHECK_ABI" >&2; exit 1; }
