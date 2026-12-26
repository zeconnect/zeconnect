#!/usr/bin/env bash
# Copies mailbox/target/deploy/ (build.sh) to a server and runs install.sh
# there as root, once the server holds exactly the files SHA256SUMS lists,
# each with its digest (kit-sums.sh check, sent over ssh). Run on the
# development machine with your own ssh access:
#
#   mailbox/deploy/push.sh root@MAILBOX_SERVER mailbox MAILBOX_HOST RELAY_ADDRESS
#   mailbox/deploy/push.sh root@RELAY_SERVER   relay   RELAY_HOST MAILBOX_HOST
#
# Install the mailbox first: the relay's install checks it reaches it.
set -euo pipefail
[ $# -ge 3 ] || { echo "usage: push.sh USER@SERVER mailbox|relay HOST..." >&2; exit 2; }
target="$1"; shift
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dist="$(cd "$here/../target/deploy" 2>/dev/null && pwd)" ||
  { echo "run mailbox/deploy/build.sh first" >&2; exit 2; }
ssh "$target" 'rm -rf /root/zeconnect-deploy && mkdir -m 700 /root/zeconnect-deploy'
scp -q -r "$dist"/* "$target:/root/zeconnect-deploy/"
ssh "$target" 'bash -s check /root/zeconnect-deploy' < "$here/kit-sums.sh"
ssh "$target" /root/zeconnect-deploy/install.sh "$@"
