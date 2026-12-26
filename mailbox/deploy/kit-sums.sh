#!/usr/bin/env bash
# The checksums of a deploy kit (a directory build.sh makes):
#
#   kit-sums.sh write DIR   writes DIR/SHA256SUMS: every file under DIR but itself
#   kit-sums.sh check DIR   fails unless DIR/SHA256SUMS lists exactly the
#                           files under DIR and each has its digest
#
# push.sh sends this script to the server and runs `check` there, before
# install.sh.
set -euo pipefail
export LC_ALL=C
[ $# -eq 2 ] || { echo "usage: kit-sums.sh write|check DIR" >&2; exit 2; }
cd "$2"
sums() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
files() { find . ! -type d ! -path ./SHA256SUMS | sed 's|^\./||' | sort; }
case "$1" in
  write) files | while IFS= read -r f; do sums "$f"; done > SHA256SUMS ;;
  check)
    if ! diff <(sed -E 's/^[0-9a-f]{64}  //' SHA256SUMS) <(files) >&2; then
      echo "SHA256SUMS does not list exactly the kit's files (above: < listed, > there)" >&2
      exit 1
    fi
    sums -c SHA256SUMS ;;
  *) echo "usage: kit-sums.sh write|check DIR" >&2; exit 2 ;;
esac
