#!/usr/bin/env bash
# Tests install.sh and uninstall.sh after build.sh, in amd64 Ubuntu 22.04 and
# 24.04 containers running systemd, with nginx serving 80/443 as on the
# target servers. lego is replaced by a stand-in that signs the certificate
# with a test CA the image trusts, so no DNS or Cloudflare is involved.
#
#   mailbox/deploy/test.sh
#
# Checks: argument and host refusals; a missing token stops with exit 3; a
# full mailbox install, on Ubuntu 24.04 and 22.04, over the earlier layout
# (one user zeconnect, secrets in var/), keeps the gateway seed's keys_hash,
# prints relay= and keys_hash= and adds only the users zeconnect-cert,
# zeconnect-front and zeconnect-mailbox, its units and ports 8443 and
# 127.0.0.1:8787; each unit runs as its own user; each secret's owner and
# mode, and no other unit's user reads it; a renewal reaches the front; a
# re-run succeeds; a restart keeps the store; nginx's files and process are
# unchanged; a user of a kit name that the kit did not add, or a gateway
# seed in both layouts, is refused and left by uninstall; a relay whose mailbox is unreachable is refused, its
# relay running as a dynamic user that reads no secret; uninstall leaves no
# trace.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dist="$here/../target/deploy"
[ -x "$dist/install.sh" ] || { echo "run build.sh first" >&2; exit 2; }
work="$(mktemp -d)"; trap 'docker rm -f zc-test-22 zc-test-m24 zc-test-m22 >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }

# Refusals that come before any change to the host, run here.
refused() { local out; out="$(bash "$dist/install.sh" "${@:2}" 2>&1)" && echo "exit 0" || echo "$out" | head -1 | grep -c "$1"; }
check "no arguments"          "$(refused usage)" 1
check "upper-case host"       "$(refused 'not a lower-case' mailbox Mailbox.example.org 192.0.2.10)" 1
check "empty label"           "$(refused 'not a lower-case' mailbox mailbox..example.org 192.0.2.10)" 1
check "leading dash"          "$(refused 'not a lower-case' mailbox -x.example.org 192.0.2.10)" 1
check "shell separator"       "$(refused 'not a lower-case' mailbox 'mb.example.org;rm' 192.0.2.10)" 1
check "relay = mailbox host"  "$(refused 'different hosts' relay a.example.org a.example.org)" 1
check "relay without mailbox" "$(refused usage relay a.example.org)" 1
check "mailbox without relay address" "$(refused usage mailbox mailbox.example.org)" 1
check "mailbox relay address not an IP" "$(refused 'not an IP address' mailbox mailbox.example.org relay.example)" 1

# The test CA and the stand-in lego.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=zeconnect test CA" \
  -days 2 -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
cp -R "$dist" "$work/kit"
cat > "$work/kit/lego" <<'EOF'
#!/bin/sh
set -eu
while [ $# -gt 0 ]; do case "$1" in --domains) dom="$2"; shift;; --path) p="$2"; shift;; --deploy-hook) hook="$2"; shift;; esac; shift; done
test -s "$CF_DNS_API_TOKEN_FILE"
c="$p/certificates"; mkdir -p "$c"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$dom" -keyout "$c/$dom.key" -out /tmp/csr 2>/dev/null
printf "subjectAltName=DNS:%s\n" "$dom" > /tmp/ext
openssl x509 -req -in /tmp/csr -CA /ca/ca.pem -CAkey /ca/ca.key -CAserial /tmp/ca.srl -CAcreateserial -days 1 -extfile /tmp/ext -out "$c/$dom.crt" 2>/dev/null
LEGO_HOOK_CERT_PATH="$c/$dom.crt" LEGO_HOOK_CERT_KEY_PATH="$c/$dom.key" "$hook"
EOF
chmod 0755 "$work/kit/lego"; chmod 0644 "$work/ca.key"
mkdir "$work/ca"; mv "$work/ca.key" "$work/ca.pem" "$work/ca/"

for v in 22.04 24.04; do
  cat > "$work/Dockerfile.$v" <<EOF
FROM ubuntu:$v
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv nginx curl ca-certificates openssl >/dev/null
COPY ca/ca.pem /usr/local/share/ca-certificates/zeconnect-test.crt
RUN update-ca-certificates >/dev/null 2>&1 && systemctl enable nginx && systemctl mask systemd-binfmt.service proc-sys-fs-binfmt_misc.automount proc-sys-fs-binfmt_misc.mount
CMD ["/sbin/init"]
EOF
  docker build -q --platform linux/amd64 -t "zeconnect-deploy-test:$v" -f "$work/Dockerfile.$v" "$work" >/dev/null
done

start() {
  docker run -d --name "$1" --privileged --platform linux/amd64 -v "$work/kit:/kit:ro" -v "$work/ca:/ca:ro" "zeconnect-deploy-test:$2" >/dev/null
  for _ in $(seq 1 30); do docker exec "$1" systemctl is-active --quiet nginx 2>/dev/null && break; sleep 1; done
  docker exec "$1" systemctl is-active --quiet nginx 2>/dev/null || {
    echo "FAIL $2 container: its systemd started no service (nginx: $(docker exec "$1" systemctl is-active nginx 2>&1)); the $2 lane cannot run under this Docker"
    return 1
  }
  # The units set PrivateUsers=true; a Docker that cannot make a user
  # namespace for a unit (exit 217) cannot start them at all.
  docker exec "$1" systemd-run --wait -q -p PrivateUsers=true /bin/true 2>/dev/null || {
    echo "FAIL $2 container: its systemd cannot give a unit PrivateUsers=true; the $2 lane cannot run under this Docker"
    return 1
  }
  docker exec "$1" sh -c 'cp -r /kit /root/kit; md5sum /etc/nginx/nginx.conf /etc/nginx/sites-enabled/* > /root/nginx.md5; pidof nginx > /root/nginx.pid
    getent passwd | cut -d: -f1 > /root/users; getent group | cut -d: -f1 > /root/groups; ls /etc/systemd/system > /root/units
    awk "\$4==\"0A\"{print \$2}" /proc/net/tcp | sort -u > /root/listen'
}
put_token() { docker exec "$1" sh -c 'printf "test-token\n" > /opt/zeconnect/cloudflare.token'; }
code() { docker exec "$@" >/dev/null 2>&1 && echo 0 || echo $?; }

# The full mailbox install on each release, in its own container.
mailbox_lane() {
  local c="$1" v="$2"
  # The earlier layout: one user zeconnect owning the gateway seed and an
  # old store file in var/. keys_hash of that seed, from the binary itself.
  docker exec $c sh -c 'useradd --system --home-dir /opt/zeconnect --no-create-home --shell /usr/sbin/nologin zeconnect
    install -d -o zeconnect -g zeconnect -m 0700 /opt/zeconnect/var /opt/zeconnect/var/tls /opt/zeconnect/var/lego
    head -c 32 /dev/urandom > /opt/zeconnect/var/gateway.seed; head -c 8224 /dev/urandom > /opt/zeconnect/var/frames
    cp /opt/zeconnect/var/gateway.seed /root/old.seed; chown -R zeconnect:zeconnect /opt/zeconnect/var'
  local old_hash
  old_hash="$(docker exec $c sh -c 'timeout 3 /root/kit/zeconnect-mailbox 127.0.0.1:18999 --seed-file /root/old.seed | head -1' || true)"
  check "$v old seed's keys_hash read" "$(echo "$old_hash" | grep -cE '^keys_hash [0-9a-f]{64}$')" 1
  check "$v missing token stops with 3" "$(code $c /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10)" 3
  put_token $c
  out="$(docker exec $c /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10 2>&1 || true)"
  check "$v install prints relay" "$(echo "$out" | grep -c '^relay=https://mailbox.example.org:8443$')" 1
  check "$v install prints keys_hash" "$(echo "$out" | grep -cE '^keys_hash=[0-9a-f]{64}$')" 1
  check "$v keys_hash kept from the earlier layout" "$(echo "$out" | sed -n 's/^keys_hash=//p')" "${old_hash#keys_hash }"
  check "$v gateway seed moved" "$(code $c cmp -s /root/old.seed /opt/zeconnect/var/mailbox/gateway.seed)" 0
  check "$v nothing left in var/" "$(docker exec $c sh -c 'ls /opt/zeconnect/var | tr "\n" " "')" "lego mailbox tls "
  check "$v earlier user removed" "$(code $c id zeconnect)" 1
  check "$v re-run" "$(code $c /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10)" 0
  check "$v mailbox runs as its user" "$(docker exec $c ps -o user:32= -C zeconnect-mailbox | tr -d ' \n')" "zeconnect-mailbox"
  check "$v front runs as its user" "$(docker exec $c ps -o user:32= -C zeconnect-tls-front | tr -d ' \n')" "zeconnect-front"
  check "$v front reserves the relay's slots" "$(docker exec $c grep -c -- ' --reserve 192.0.2.10$' /etc/systemd/system/zeconnect-tls-front.service)" 1
  # A refused address leaves the unit file and the running front as they were.
  front_state() { docker exec $c sh -c 'systemctl show -p MainPID --value zeconnect-tls-front; md5sum < /etc/systemd/system/zeconnect-tls-front.service'; }
  local front; front="$(front_state)"
  for bad in relay.example 192.0.2.10:8443 192.0.2.0/24 "192.0.2.10 --upload-rate 1" "2001:DB8::1" 999.0.2.10 192.0.2.010 1:2 2001:db8:::7; do
    check "$v relay address $bad refused" "$(docker exec $c /root/kit/install.sh mailbox mailbox.example.org "$bad" 2>&1 | head -1)" "not an IP address: $bad"
    check "$v relay address $bad changes nothing" "$(front_state)" "$front"
  done
  check "$v front runs with the reserve" "$(docker exec $c sh -c 'tr "\0" " " < /proc/$(systemctl show -p MainPID --value zeconnect-tls-front)/cmdline' | grep -c -- '--reserve 192.0.2.10')" 1
  check "$v IPv6 relay address taken" "$(code $c /root/kit/install.sh mailbox mailbox.example.org 2001:db8::7)" 0
  check "$v front reserves an IPv6 relay" "$(docker exec $c grep -c -- ' --reserve 2001:db8::7$' /etc/systemd/system/zeconnect-tls-front.service)" 1
  check "$v re-run without a relay address refused" "$(code $c /root/kit/install.sh mailbox mailbox.example.org)" 2
  check "$v front reserve kept" "$(docker exec $c grep -c -- ' --reserve 2001:db8::7$' /etc/systemd/system/zeconnect-tls-front.service)" 1
  check "$v listeners added" "$(docker exec $c sh -c 'awk "\$4==\"0A\"{print \$2}" /proc/net/tcp | sort -u | grep -vxF -f /root/listen | tr "\n" " "')" \
    "00000000:20FB 0100007F:2253 "
  check "$v users added" "$(docker exec $c sh -c 'getent passwd | cut -d: -f1 | grep -vxF -f /root/users | sort | tr "\n" " "')" \
    "zeconnect-cert zeconnect-front zeconnect-mailbox "
  check "$v groups added" "$(docker exec $c sh -c 'getent group | cut -d: -f1 | grep -vxF -f /root/groups | sort | tr "\n" " "')" \
    "zeconnect-cert zeconnect-front zeconnect-mailbox "
  check "$v units added" "$(docker exec $c sh -c 'ls /etc/systemd/system | grep -vxF -f /root/units | tr "\n" " "')" \
    "zeconnect-cert.service zeconnect-cert.timer zeconnect-mailbox.service zeconnect-tls-front.service "
  check "$v mailbox front has no upload budget" "$(docker exec $c sh -c 'grep "^ExecStart=" /etc/systemd/system/zeconnect-tls-front.service')" \
    "ExecStart=/opt/zeconnect/bin/zeconnect-tls-front 0.0.0.0:8443 127.0.0.1:8787 --cert /opt/zeconnect/var/tls/cert.pem --key /opt/zeconnect/var/tls/key.pem --reserve 2001:db8::7"
  # Owner and mode of each secret and of the directories holding them.
  own() { docker exec $c stat -c '%a %U %G' "$1"; }
  check "$v /opt/zeconnect" "$(own /opt/zeconnect)" "755 root root"
  check "$v var" "$(own /opt/zeconnect/var)" "711 root root"
  check "$v token" "$(own /opt/zeconnect/cloudflare.token)" "600 zeconnect-cert zeconnect-cert"
  check "$v lego directory" "$(own /opt/zeconnect/var/lego)" "700 zeconnect-cert zeconnect-cert"
  check "$v tls directory" "$(own /opt/zeconnect/var/tls)" "2750 zeconnect-cert zeconnect-front"
  check "$v tls key" "$(own /opt/zeconnect/var/tls/key.pem)" "640 zeconnect-cert zeconnect-front"
  check "$v mailbox directory" "$(own /opt/zeconnect/var/mailbox)" "700 zeconnect-mailbox zeconnect-mailbox"
  for f in gateway.seed store.key frames; do
    check "$v $f" "$(own /opt/zeconnect/var/mailbox/$f)" "600 zeconnect-mailbox zeconnect-mailbox"
  done
  check "$v store key length" "$(docker exec $c stat -c %s /opt/zeconnect/var/mailbox/store.key)" 32
  check "$v relay.key" "$(own /opt/zeconnect/var/mailbox/relay.key)" "600 zeconnect-mailbox zeconnect-mailbox"
  check "$v relay key length" "$(docker exec $c stat -c %s /opt/zeconnect/var/mailbox/relay.key)" 32
  check "$v install prints relay_key" "$(echo "$out" | grep -c '^relay_key=/opt/zeconnect/var/mailbox/relay.key ')" 1
  check "$v POST without the relay key refused" "$(docker exec $c curl -s --max-time 10 -o /dev/null -w '%{http_code}' --resolve mailbox.example.org:8443:127.0.0.1 -X POST -H 'Content-Type: message/ohttp-req' --data-binary x https://mailbox.example.org:8443/.well-known/ohttp-gateway)" 403
  check "$v POST with the relay key reaches the gateway" "$(docker exec $c sh -c 'curl -s --max-time 10 -o /dev/null -w "%{http_code}" --resolve mailbox.example.org:8443:127.0.0.1 -X POST -H "Content-Type: message/ohttp-req" -H "Zeconnect-Relay-Key: $(od -An -tx1 /opt/zeconnect/var/mailbox/relay.key | tr -d " \n")" --data-binary x https://mailbox.example.org:8443/.well-known/ohttp-gateway')" 400
  check "$v key configuration still public" "$(docker exec $c curl -s --max-time 10 -o /dev/null -w '%{http_code}' --resolve mailbox.example.org:8443:127.0.0.1 https://mailbox.example.org:8443/.well-known/ohttp-gateway)" 200
  check "$v old store file emptied" "$(docker exec $c stat -c %s /opt/zeconnect/var/mailbox/frames)" 32
  # File permissions alone, outside any unit's namespace: each user reads
  # its own secrets and no other unit's.
  reads() { docker exec $c runuser -u "$1" -- cat "$2" >/dev/null 2>&1 && echo yes || echo no; }
  lists() { docker exec $c runuser -u "$1" -- ls "$2" >/dev/null 2>&1 && echo yes || echo no; }
  check "$v cert reads the token" "$(reads zeconnect-cert /opt/zeconnect/cloudflare.token)" yes
  check "$v front cannot read the token" "$(reads zeconnect-front /opt/zeconnect/cloudflare.token)" no
  check "$v mailbox cannot read the token" "$(reads zeconnect-mailbox /opt/zeconnect/cloudflare.token)" no
  check "$v cert lists lego's directory" "$(lists zeconnect-cert /opt/zeconnect/var/lego)" yes
  check "$v front cannot list lego's directory" "$(lists zeconnect-front /opt/zeconnect/var/lego)" no
  check "$v mailbox cannot list lego's directory" "$(lists zeconnect-mailbox /opt/zeconnect/var/lego)" no
  check "$v front cannot list the mailbox directory" "$(lists zeconnect-front /opt/zeconnect/var/mailbox)" no
  check "$v cert cannot list the mailbox directory" "$(lists zeconnect-cert /opt/zeconnect/var/mailbox)" no
  check "$v mailbox cannot list the tls directory" "$(lists zeconnect-mailbox /opt/zeconnect/var/tls)" no
  for s in gateway.seed store.key frames; do
    check "$v mailbox reads $s" "$(reads zeconnect-mailbox /opt/zeconnect/var/mailbox/$s)" yes
    check "$v cert cannot read $s" "$(reads zeconnect-cert /opt/zeconnect/var/mailbox/$s)" no
    check "$v front cannot read $s" "$(reads zeconnect-front /opt/zeconnect/var/mailbox/$s)" no
  done
  check "$v front reads the tls key" "$(reads zeconnect-front /opt/zeconnect/var/tls/key.pem)" yes
  check "$v mailbox cannot read the tls key" "$(reads zeconnect-mailbox /opt/zeconnect/var/tls/key.pem)" no
  check "$v nobody cannot read the tls key" "$(reads nobody /opt/zeconnect/var/tls/key.pem)" no
  # A renewal: the hook writes a new pair the front can read, and the
  # front serves it on the next handshake.
  served() { docker exec $c sh -c 'openssl s_client -connect 127.0.0.1:8443 -servername mailbox.example.org </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256'; }
  local before after
  before="$(served)"
  check "$v front serves a certificate" "$(echo "$before" | grep -c Fingerprint)" 1
  check "$v renewal runs" "$(code $c systemctl start zeconnect-cert.service)" 0
  after="$(served)"
  check "$v front serves the renewed certificate" "$([ -n "$after" ] && [ "$after" != "$before" ] && echo new || echo same)" new
  check "$v renewed key" "$(own /opt/zeconnect/var/tls/key.pem)" "640 zeconnect-cert zeconnect-front"
  check "$v renewed certificate" "$(own /opt/zeconnect/var/tls/cert.pem)" "640 zeconnect-cert zeconnect-front"
  # A restart loads the store under the kept key instead of emptying it.
  docker exec $c systemctl restart zeconnect-mailbox
  sleep 2
  check "$v first start makes the store key" "$(docker exec $c sh -c 'journalctl -u zeconnect-mailbox -o cat --no-pager | grep -c "kept across restarts, a new store key"')" 1
  check "$v restart keeps the store" "$(docker exec $c sh -c 'journalctl -u zeconnect-mailbox -o cat --no-pager | tail -n 5 | grep -c "kept across restarts, 0 held again, 0 expired, 0 unopened"')" 1
  check "$v restart keeps the store file's header" "$(docker exec $c sh -c 'head -c 16 /opt/zeconnect/var/mailbox/frames')" "zeconnect-store1"
  check "$v timer active" "$(docker exec $c systemctl is-active zeconnect-cert.timer)" active
  # Each process's own view of the secrets (its mount namespace through /proc/PID/root).
  seen() { docker exec $c sh -c "p=\$(systemctl show -p MainPID --value $1); wc -c < /proc/\$p/root$2 2>/dev/null || echo none"; }
  check "$v token readable on the host" "$(docker exec $c sh -c 'wc -c < /opt/zeconnect/cloudflare.token')" 11
  check "$v mailbox cannot read the token" "$(seen zeconnect-mailbox /opt/zeconnect/cloudflare.token)" 0
  check "$v mailbox cannot read the TLS key" "$(seen zeconnect-mailbox /opt/zeconnect/var/tls/key.pem)" none
  check "$v front cannot read the token" "$(seen zeconnect-tls-front /opt/zeconnect/cloudflare.token)" 0
  check "$v front cannot see the mailbox directory" "$(seen zeconnect-tls-front /opt/zeconnect/var/mailbox/gateway.seed)" none
  check "$v front reads its key" "$(seen zeconnect-tls-front /opt/zeconnect/var/tls/key.pem | grep -c '^[1-9]')" 1
  check "$v nginx files unchanged" "$(code $c md5sum -c --quiet /root/nginx.md5)" 0
  check "$v nginx not restarted" "$(code $c sh -c '[ "$(pidof nginx)" = "$(cat /root/nginx.pid)" ]')" 0
  docker exec $c sh -c 'printf "[Service]\nExecStart=/bin/true\n" > /etc/systemd/system/zeconnect-cert.timer'
  check "$v foreign unit of the same name refused" "$(code $c /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10)" 2
  docker exec $c /root/kit/uninstall.sh >/dev/null 2>&1 || true
  check "$v foreign unit left by uninstall" "$(code $c test -e /etc/systemd/system/zeconnect-cert.timer)" 0
  docker exec $c rm /etc/systemd/system/zeconnect-cert.timer
  check "$v uninstall: no /opt/zeconnect" "$(code $c test -e /opt/zeconnect)" 1
  check "$v uninstall: users as before" "$(docker exec $c sh -c 'getent passwd | cut -d: -f1 | cmp -s - /root/users && echo same')" same
  check "$v uninstall: groups as before" "$(docker exec $c sh -c 'getent group | cut -d: -f1 | cmp -s - /root/groups && echo same')" same
  check "$v uninstall: no units" "$(docker exec $c sh -c 'ls /etc/systemd/system | grep -c zeconnect' || true)" 0
  check "$v uninstall: listeners as before" "$(docker exec $c sh -c 'awk "\$4==\"0A\"{print \$2}" /proc/net/tcp | sort -u | cmp -s - /root/listen && echo same')" same
  # A user of a kit name that the kit did not add: refused before any
  # change, and left by uninstall. Home elsewhere, then a login shell.
  for how in "--home-dir /var/empty --shell /usr/sbin/nologin" "--home-dir /opt/zeconnect --shell /bin/sh"; do
    docker exec $c sh -c "useradd --system --no-create-home $how zeconnect-front"
    check "$v foreign user ($how) refused" "$(docker exec $c /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10 2>&1 | grep -c '^user zeconnect-front exists and is not a zeconnect user$')" 1
    check "$v foreign user ($how): nothing installed" "$(code $c test -e /opt/zeconnect)" 1
    docker exec $c /root/kit/uninstall.sh >/dev/null 2>&1 || true
    check "$v foreign user ($how) left by uninstall" "$(code $c id zeconnect-front)" 0
    docker exec $c userdel zeconnect-front
  done
  docker exec $c sh -c "useradd --system --no-create-home --shell /usr/sbin/nologin zeconnect-relay"
  check "$v static zeconnect-relay refused" "$(docker exec $c /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10 2>&1 | grep -c '^user zeconnect-relay exists and is not a zeconnect user$')" 1
  docker exec $c userdel zeconnect-relay
  # A gateway seed both in var/ and in var/mailbox/: refused, neither moved.
  docker exec $c sh -c 'mkdir -p /opt/zeconnect/var/mailbox; echo a > /opt/zeconnect/var/gateway.seed; echo b > /opt/zeconnect/var/mailbox/gateway.seed'
  check "$v two gateway seeds refused" "$(docker exec $c /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10 2>&1 | grep -c 'gateway.seed both exist$')" 1
  check "$v two gateway seeds left" "$(docker exec $c cat /opt/zeconnect/var/gateway.seed /opt/zeconnect/var/mailbox/gateway.seed | tr -d '\n')" ab
  docker exec $c /root/kit/uninstall.sh >/dev/null 2>&1 || true
  check "$v uninstall after the refusal: users as before" "$(docker exec $c sh -c 'getent passwd | cut -d: -f1 | cmp -s - /root/users && echo same')" same
}
for v in 24.04 22.04; do
  c="zc-test-m${v%%.*}"
  if start "$c" "$v"; then mailbox_lane "$c" "$v"; else fails=$((fails + 1)); fi
  docker rm -f "$c" >/dev/null 2>&1 || true
done

start zc-test-22 22.04 || exit 1
docker exec -d zc-test-22 openssl s_server -quiet -accept 8443 -cert /ca/ca.pem -key /ca/ca.key
sleep 2
docker exec zc-test-22 /root/kit/install.sh mailbox mailbox.example.org 192.0.2.10 >/dev/null 2>&1 && r=0 || r=$?
check "22.04 8443 held by another process refused" "$r" 2
docker exec zc-test-22 pkill -x openssl || true
check "22.04 relay missing token stops with 3" "$(code zc-test-22 /root/kit/install.sh relay relay.zeconnect-test.invalid mailbox.zeconnect-test.invalid)" 3
put_token zc-test-22
check "22.04 relay missing relay key stops with 3" "$(code zc-test-22 /root/kit/install.sh relay relay.zeconnect-test.invalid mailbox.zeconnect-test.invalid)" 3
docker exec zc-test-22 sh -c 'head -c 31 /dev/urandom > /opt/zeconnect/relay.key'
check "22.04 relay key of 31 bytes stops with 3" "$(code zc-test-22 /root/kit/install.sh relay relay.zeconnect-test.invalid mailbox.zeconnect-test.invalid)" 3
docker exec zc-test-22 sh -c 'head -c 32 /dev/urandom > /opt/zeconnect/relay.key'
check "22.04 relay with unreachable mailbox refused" "$(code zc-test-22 /root/kit/install.sh relay relay.zeconnect-test.invalid mailbox.zeconnect-test.invalid)" 2
check "22.04 relay front has the upload budget" "$(docker exec zc-test-22 sh -c 'grep -c "^ExecStart=.* --upload-rate 262144$" /etc/systemd/system/zeconnect-tls-front.service')" 1
check "22.04 relay runs as its dynamic user" "$(docker exec zc-test-22 ps -o user:32= -C zeconnect-ohttp-relay | tr -d ' \n')" "zeconnect-relay"
check "22.04 relay user resolves while it runs" "$(code zc-test-22 runuser -u zeconnect-relay -- true)" 0
check "22.04 relay user is not in /etc/passwd" "$(code zc-test-22 grep -q '^zeconnect-relay:' /etc/passwd)" 1
check "22.04 relay host users added" "$(docker exec zc-test-22 sh -c 'grep -o "^[^:]*" /etc/passwd | grep -vxF -f /root/users | sort | tr "\n" " "')" "zeconnect-cert zeconnect-front "
check "22.04 relay key is root's" "$(docker exec zc-test-22 stat -c '%a %U %G' /opt/zeconnect/relay.key)" "600 root root"
check "22.04 relay env is root's" "$(docker exec zc-test-22 stat -c '%a %U %G' /opt/zeconnect/relay.env)" "600 root root"
check "22.04 relay env holds the key" "$(docker exec zc-test-22 sh -c 'grep -c "^ZECONNECT_RELAY_KEY=$(od -An -tx1 -v /opt/zeconnect/relay.key | tr -d " \n")$" /opt/zeconnect/relay.env')" 1
check "22.04 relay process has the key" "$(docker exec zc-test-22 sh -c 'tr "\0" "\n" < /proc/$(systemctl show -p MainPID --value zeconnect-ohttp-relay)/environ | grep -c "^ZECONNECT_RELAY_KEY="')" 1
for s in /opt/zeconnect/cloudflare.token /opt/zeconnect/var/tls/key.pem /opt/zeconnect/relay.key /opt/zeconnect/relay.env; do
  check "22.04 relay user cannot read $s" "$(docker exec zc-test-22 runuser -u zeconnect-relay -- cat $s >/dev/null 2>&1 && echo yes || echo no)" no
done
check "22.04 nginx not restarted" "$(code zc-test-22 sh -c '[ "$(pidof nginx)" = "$(cat /root/nginx.pid)" ]')" 0

echo "$fails failed"
[ "$fails" -eq 0 ]
