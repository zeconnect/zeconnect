#!/usr/bin/env bash
# Installs one zeconnect server on Ubuntu 22.04 or 24.04, as root, from a
# directory holding this script, units/, zeconnect-cert-deploy, lego and the
# binaries for the role (build.sh makes them; push.sh copies them):
#
#   install.sh mailbox MAILBOX_HOST RELAY_ADDRESS
#   install.sh relay   RELAY_HOST MAILBOX_HOST
#
# Listens on 0.0.0.0:8443 only (zeconnect-tls-front), forwarding to
#   mailbox: zeconnect-mailbox on 127.0.0.1:8787;
#   relay:   zeconnect-ohttp-relay on 127.0.0.1:8788, which forwards to
#            https://MAILBOX_HOST:8443/.well-known/ohttp-gateway.
# The relay's front gives each client address 256 KiB/s of upload
# (--upload-rate): a request is about 5.5 KB, so ~47 a second, and an app
# polling uses ~2. The mailbox's front has no budget: it takes a POST only
# with the mailbox's relay key (var/mailbox/relay.key, made at its first
# start), which the relay sends, so every PUT comes through the relay's
# budget; a GET of the key configuration is anybody's. RELAY_ADDRESS, the
# IP address the relay host connects from (required), gives the relay its
# own connection slots on the mailbox's front (--reserve), so other clients
# filling the front's shared slots do not shut the relay out. The relay's install
# needs that key in /opt/zeconnect/relay.key (the mailbox's install prints
# how to copy it); until the relay holds it, the mailbox refuses the relay.
# The certificate comes from Let's Encrypt by DNS-01 (lego, Cloudflare); the
# API token must be in /opt/zeconnect/cloudflare.token first (the script
# prints how). Nothing else on the host is read or changed: no packages, no
# web server, no firewall. Everything it adds is listed in uninstall.sh.
#
# Each unit runs as its own user, and each secret is readable by that user
# alone (file permissions; each unit's InaccessiblePaths= hides the others'
# secrets as well):
#   zeconnect-cert     cloudflare.token, var/lego (lego's account and keys);
#                      writes var/tls
#   zeconnect-front    reads var/tls through its group: the directory is
#                      zeconnect-cert:zeconnect-front 2750, so a renewed
#                      pair is created in that group and made 0640
#   zeconnect-mailbox  var/mailbox: gateway.seed, store.key, frames
#   zeconnect-relay    no files; a DynamicUser of the relay unit
# A user of one of these names that this kit did not add (home other than
# /opt/zeconnect, or a login shell) stops the install. An install over the
# earlier layout, where every unit ran as user zeconnect, moves the gateway
# seed and store into var/mailbox and removes that user.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
role="${1:-}"
host_ok() { [[ "$1" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && "$1" == *.* && "$1" != *..* ]]; }
die() { echo "$*" >&2; exit 2; }

case "$role" in
  mailbox) [ $# -eq 3 ] || die "usage: install.sh mailbox MAILBOX_HOST RELAY_ADDRESS"
           host="$2"; mailbox_host="$2"; app=zeconnect-mailbox; upstream=127.0.0.1:8787
           [[ "$3" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || ( "$3" =~ ^[0-9a-f:.]+$ && "$3" == *:* ) ]] \
             || die "not an IP address: $3"
           front_args=" --reserve $3" ;;
  relay)   [ $# -eq 3 ] || die "usage: install.sh relay RELAY_HOST MAILBOX_HOST"
           host="$2"; mailbox_host="$3"; app=zeconnect-ohttp-relay; upstream=127.0.0.1:8788
           front_args=" --upload-rate 262144" ;;
  *) die "usage: install.sh mailbox MAILBOX_HOST RELAY_ADDRESS | relay RELAY_HOST MAILBOX_HOST" ;;
esac
host_ok "$host" || die "not a lower-case host name: $host"
host_ok "$mailbox_host" || die "not a lower-case host name: $mailbox_host"
[ "$role" = mailbox ] || [ "$host" != "$mailbox_host" ] || die "the relay and the mailbox need different hosts"
[ "$(id -u)" -eq 0 ] || die "run as root"
for f in "$app" zeconnect-tls-front lego zeconnect-cert-deploy; do
  [ -x "$here/$f" ] || die "$here/$f not found or not executable"
done
command -v curl >/dev/null || die "curl is not installed"
# The front's own parser decides what an address is, before anything on the
# host changes: given --reserve alone it answers its usage for an address it
# takes, and names the address otherwise.
if [ "$role" = mailbox ]; then
  answer="$("$here/zeconnect-tls-front" --reserve "$3" 2>&1 || true)"
  [[ "$answer" == usage:* ]] || die "not an IP address: $3"
fi

O=/opt/zeconnect
units="$app.service zeconnect-tls-front.service zeconnect-cert.service zeconnect-cert.timer"

# True when a TCP socket listens on port $1 (IPv4 or IPv6), from /proc/net.
port_busy() {
  [ -r /proc/net/tcp ] || die "/proc/net/tcp is not readable"
  awk -v want=":$(printf '%04X' "$1")" \
    '$4 == "0A" && substr($2, length($2) - 4) == want { found = 1 } END { exit !found }' \
    /proc/net/tcp $( [ -r /proc/net/tcp6 ] && echo /proc/net/tcp6 )
}
# A port may be busy only when this install's own unit holds it.
for pu in "8443:zeconnect-tls-front" "${upstream##*:}:$app"; do
  p="${pu%%:*}"; u="${pu#*:}"
  if port_busy "$p" && ! systemctl is-active --quiet "$u"; then
    die "port $p is in use by something else"
  fi
done
# An existing unit of the same name that this kit did not write is not replaced.
marker='# Installed by the zeconnect deploy kit'
for u in $units; do
  f="/etc/systemd/system/$u"
  [ ! -e "$f" ] || head -1 "$f" | grep -qF "$marker" || die "$f exists and is not a zeconnect unit"
done
# The users this kit adds have home $O and no login shell; any other user of
# one of these names is not replaced, and uninstall.sh leaves it.
users="zeconnect-cert zeconnect-front"
[ "$role" = relay ] || users="$users zeconnect-mailbox"
ours() { [ "$(getent passwd "$1" | cut -d: -f6,7)" = "$O:/usr/sbin/nologin" ]; }
for u in $users; do
  ! getent passwd "$u" >/dev/null || ours "$u" || die "user $u exists and is not a zeconnect user"
done
# The relay's user is dynamic (getent shows it while the relay runs); a
# static one of its name would be used in its place.
! grep -q '^zeconnect-relay:' /etc/passwd || die "user zeconnect-relay exists and is not a zeconnect user"
for u in $users; do
  getent passwd "$u" >/dev/null ||
    useradd --system --user-group --home-dir "$O" --no-create-home --shell /usr/sbin/nologin "$u"
done
install -d "$O/bin" "$O/var/lego" "$O/var/tls"
chown root:root "$O" "$O/bin" "$O/var"
chmod 0755 "$O" "$O/bin"
chmod 0711 "$O/var"
chown -R zeconnect-cert:zeconnect-cert "$O/var/lego"
chmod 0700 "$O/var/lego"
chown -R zeconnect-cert:zeconnect-front "$O/var/tls"
chmod 2750 "$O/var/tls"
find "$O/var/tls" -type f -exec chmod 0640 {} +
if [ "$role" = mailbox ]; then
  install -d "$O/var/mailbox"
  # The earlier layout kept these in var/: the gateway seed must move, or
  # paired apps' keys_hash no longer matches.
  for f in gateway.seed store.key frames; do
    [ -e "$O/var/$f" ] || continue
    [ ! -e "$O/var/mailbox/$f" ] || die "$O/var/$f and $O/var/mailbox/$f both exist"
    mv "$O/var/$f" "$O/var/mailbox/$f"
  done
  chown -R zeconnect-mailbox:zeconnect-mailbox "$O/var/mailbox"
  chmod 0700 "$O/var/mailbox"
  find "$O/var/mailbox" -type f -exec chmod 0600 {} +
fi
for f in "$app" zeconnect-tls-front lego zeconnect-cert-deploy; do
  install -o root -g root -m 0755 "$here/$f" "$O/bin/$f"
done

render() {
  sed -e "s/@HOST@/$host/g" -e "s/@MAILBOX_HOST@/$mailbox_host/g" \
      -e "s/@APP@/$app/g" -e "s/@UPSTREAM@/$upstream/g" \
      -e "s/@FRONT_ARGS@/$front_args/g" "$here/units/$1"
}
for u in $units; do
  render "$u" > "/etc/systemd/system/$u.tmp"
  ! grep -q '@[A-Z_]*@' "/etc/systemd/system/$u.tmp" || die "$u: placeholder left unrendered"
  head -1 "/etc/systemd/system/$u.tmp" | grep -qF "$marker" || die "$u: marker line missing"
  chmod 0644 "/etc/systemd/system/$u.tmp"
  mv -f "/etc/systemd/system/$u.tmp" "/etc/systemd/system/$u"
done
systemctl daemon-reload

tok="$O/cloudflare.token"
if ! [ -s "$tok" ]; then
  cat >&2 <<EOF
$tok is missing. Copy the Cloudflare token to the clipboard,
then run on your Mac:

  pbpaste | ssh root@THIS_SERVER 'umask 077; cat > $tok && chown zeconnect-cert:zeconnect-cert $tok && chmod 600 $tok && wc -c < $tok'

and run install.sh again.
EOF
  exit 3
fi
chown zeconnect-cert:zeconnect-cert "$tok"; chmod 0600 "$tok"

if [ "$role" = relay ]; then
  rk="$O/relay.key"
  if ! [ -f "$rk" ] || [ "$(wc -c < "$rk")" -ne 32 ]; then
    cat >&2 <<EOF
$rk is missing or not 32 bytes. Copy the mailbox's relay key from your Mac:

  ssh root@$mailbox_host 'cat $O/var/mailbox/relay.key' | ssh root@THIS_SERVER 'umask 077; cat > $rk && wc -c < $rk'

and run install.sh again.
EOF
    exit 3
  fi
  chown root:root "$rk"; chmod 0600 "$rk"
  ( umask 077; printf 'ZECONNECT_RELAY_KEY=%s\n' "$(od -An -tx1 -v "$rk" | tr -d ' \n')" > "$O/relay.env" )
  chown root:root "$O/relay.env"; chmod 0600 "$O/relay.env"
fi

systemctl enable --quiet --now "$app.service"
if ! [ -s "$O/var/tls/cert.pem" ]; then
  systemctl start zeconnect-cert.service ||
    { journalctl -u zeconnect-cert.service -n 30 --no-pager -o cat; die "certificate not issued"; }
  [ -s "$O/var/tls/cert.pem" ] && [ -s "$O/var/tls/key.pem" ] || die "lego ran but no certificate was deployed"
fi
systemctl enable --quiet zeconnect-cert.timer
systemctl start zeconnect-cert.timer
systemctl enable --quiet zeconnect-tls-front.service
systemctl restart zeconnect-tls-front.service "$app.service"
# The earlier layout's shared user, once nothing runs as it.
if getent passwd zeconnect >/dev/null && ours zeconnect; then
  if pgrep -u zeconnect >/dev/null; then
    echo "user zeconnect still runs a process; run install.sh again to remove it" >&2
  else
    userdel zeconnect
    ! getent group zeconnect >/dev/null || groupdel zeconnect
  fi
fi

# Prints the status code of `curl ARGS`, retrying for up to 15 s until it is $1.
wait_code() {
  local want="$1" code=""; shift
  for _ in $(seq 1 15); do
    code="$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "$@")" || true
    [ "$code" = "$want" ] && break
    sleep 1
  done
  echo "$code"
}

if [ "$role" = mailbox ]; then
  h=""
  for _ in $(seq 1 10); do
    h="$(journalctl -u zeconnect-mailbox -o cat --no-pager --since -5min | sed -n 's/^keys_hash //p' | tail -1)"
    [ -n "$h" ] && break
    sleep 1
  done
  [ -n "$h" ] || die "keys_hash not printed"
  code="$(wait_code 200 --resolve "$host:8443:127.0.0.1" "https://$host:8443/.well-known/ohttp-gateway")"
  [ "$code" = 200 ] || die "https://$host:8443/.well-known/ohttp-gateway answered $code"
  [ "$(wc -c < "$O/var/mailbox/relay.key" 2>/dev/null)" = 32 ] || die "the mailbox made no relay key"
  code="$(wait_code 403 --resolve "$host:8443:127.0.0.1" -X POST -H 'Content-Type: message/ohttp-req' \
    --data-binary x "https://$host:8443/.well-known/ohttp-gateway")"
  [ "$code" = 403 ] || die "a POST without the relay key answered $code"
  echo "relay=https://$host:8443"
  echo "keys_hash=$h"
  echo "relay_key=$O/var/mailbox/relay.key (copy it to the relay host's $O/relay.key)"
else
  # A body the gateway cannot open: any answer from the gateway proves the
  # path relay -> https mailbox; 502 means the relay did not reach it.
  code="$(wait_code 400 --resolve "$host:8443:127.0.0.1" -X POST \
    -H 'Content-Type: message/ohttp-req' --data-binary x "https://$host:8443/")"
  case "$code" in
    502|000|"") die "the relay did not reach https://$mailbox_host:8443 (answered $code)" ;;
    403) die "the mailbox refused the relay's key: copy $mailbox_host's $O/var/mailbox/relay.key to $O/relay.key" ;;
  esac
  echo "relay -> gateway answered $code to an unopenable request"
  echo "ohttp_relay=https://$host:8443/"
fi
