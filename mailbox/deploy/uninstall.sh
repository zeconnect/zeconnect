#!/usr/bin/env bash
# Removes everything install.sh adds, as root:
#   units  /etc/systemd/system/{zeconnect-mailbox,zeconnect-ohttp-relay,
#          zeconnect-tls-front,zeconnect-cert}.service, zeconnect-cert.timer
#   files  /opt/zeconnect (binaries, token, gateway seed, store key and
#          frames, lego account and certificates)
#   users  zeconnect-cert, zeconnect-front, zeconnect-mailbox and their
#          groups, and zeconnect from the earlier layout: each only when its
#          home is /opt/zeconnect and it has no login shell, as install.sh
#          adds them. zeconnect-relay is the relay unit's dynamic user and
#          goes when the unit stops.
#   ports  8443, and 8787 (mailbox) or 8788 (relay) on 127.0.0.1; they close
#          when the units stop.
# The gateway seed is deleted with /opt/zeconnect: paired apps built with
# its keys_hash stop working against a reinstall. Held frames go with the
# store key and file.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }
units="zeconnect-cert.timer zeconnect-cert.service zeconnect-tls-front.service zeconnect-mailbox.service zeconnect-ohttp-relay.service"
for u in $units; do
  f="/etc/systemd/system/$u"
  [ -e "$f" ] || continue
  head -1 "$f" | grep -qF '# Installed by the zeconnect deploy kit' ||
    { echo "$f is not a zeconnect unit; left in place" >&2; continue; }
  systemctl disable --now "$u" 2>/dev/null || true
  rm -f "$f"
done
systemctl daemon-reload
rm -rf /opt/zeconnect
for u in zeconnect-cert zeconnect-front zeconnect-mailbox zeconnect; do
  getent passwd "$u" >/dev/null || continue
  [ "$(getent passwd "$u" | cut -d: -f6,7)" = "/opt/zeconnect:/usr/sbin/nologin" ] ||
    { echo "user $u is not a zeconnect user; left in place" >&2; continue; }
  userdel "$u"
  ! getent group "$u" >/dev/null || groupdel "$u"
done
echo removed
