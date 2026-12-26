#!/usr/bin/env bash
# fetch-lego.sh VERSION DIR: downloads go-acme/lego's linux amd64 release
# VERSION and leaves its binary at DIR/lego.
#
# The archive must have the SHA-256 that lego.sha256, beside this script,
# records for it; a version with no line there is refused before anything is
# downloaded. To add a version, compare the archive's digest with the
# release's lego_VERSION_checksums.txt and with
# `gh attestation verify ARCHIVE -R go-acme/lego`, then add its line. The
# digest is trusted from the moment it is recorded.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: fetch-lego.sh VERSION DIR" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
archive="lego_v$1_linux_amd64.tar.gz"
want="$(awk -v f="$archive" '$2 == f { print $1 }' "$here/lego.sha256")"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || { echo "lego $1: no SHA-256 of $archive in $here/lego.sha256" >&2; exit 2; }
gh release download "v$1" -R go-acme/lego -D "$2" -p "$archive"
got="$(shasum -a 256 < "$2/$archive" | cut -d' ' -f1)"
[ "$got" = "$want" ] || { echo "lego $1: $archive has SHA-256 $got, not the recorded $want" >&2; exit 1; }
tar -xzf "$2/$archive" -C "$2" lego
