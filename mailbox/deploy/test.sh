#!/usr/bin/env bash
# Tests install.sh and uninstall.sh after build.sh, in amd64 Ubuntu 22.04 and
# 24.04 containers running systemd, with nginx serving 80/443 as on the
# target servers. lego is replaced by a stand-in that signs the certificate
# with a test CA the image trusts, so no DNS or Cloudflare is involved.
#
#   mailbox/deploy/test.sh
#
# Checks: argument and host refusals; a missing token stops with exit 3; a
# full mailbox install, on Ubuntu 24.04 and 22.04, prints relay= and keys_hash= and adds
# only the zeconnect user, its units and ports 8443 and 127.0.0.1:8787; a
# re-run succeeds; the store key is the mailbox's and a restart keeps the
# store; nginx's files and process are unchanged; a relay whose
# mailbox is unreachable is refused; uninstall leaves no trace.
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
check "upper-case host"       "$(refused 'not a lower-case' mailbox Mailbox.example.org)" 1
check "empty label"           "$(refused 'not a lower-case' mailbox mailbox..example.org)" 1
check "leading dash"          "$(refused 'not a lower-case' mailbox -x.example.org)" 1
check "shell separator"       "$(refused 'not a lower-case' mailbox 'mb.example.org;rm')" 1
check "relay = mailbox host"  "$(refused 'different hosts' relay a.example.org a.example.org)" 1
check "relay without mailbox" "$(refused usage relay a.example.org)" 1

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
  docker exec "$1" sh -c 'cp -r /kit /root/kit; md5sum /etc/nginx/nginx.conf /etc/nginx/sites-enabled/* > /root/nginx.md5; pidof nginx > /root/nginx.pid
    getent passwd | cut -d: -f1 > /root/users; ls /etc/systemd/system > /root/units
    awk "\$4==\"0A\"{print \$2}" /proc/net/tcp | sort -u > /root/listen'
}
put_token() { docker exec "$1" sh -c 'printf "test-token\n" > /opt/zeconnect/cloudflare.token'; }
code() { docker exec "$@" >/dev/null 2>&1 && echo 0 || echo $?; }

# The full mailbox install on each release, in its own container.
mailbox_lane() {
  local c="$1" v="$2"
  check "$v missing token stops with 3" "$(code $c /root/kit/install.sh mailbox mailbox.example.org)" 3
  put_token $c
  out="$(docker exec $c /root/kit/install.sh mailbox mailbox.example.org 2>&1 || true)"
  check "$v install prints relay" "$(echo "$out" | grep -c '^relay=https://mailbox.example.org:8443$')" 1
  check "$v install prints keys_hash" "$(echo "$out" | grep -cE '^keys_hash=[0-9a-f]{64}$')" 1
  check "$v re-run" "$(code $c /root/kit/install.sh mailbox mailbox.example.org)" 0
  check "$v services run as zeconnect" "$(docker exec $c ps -o user= -C zeconnect-mailbox,zeconnect-tls-front | sort -u | tr -d ' \n')" "zeconnect"
  check "$v listeners added" "$(docker exec $c sh -c 'awk "\$4==\"0A\"{print \$2}" /proc/net/tcp | sort -u | grep -vxF -f /root/listen | tr "\n" " "')" \
    "00000000:20FB 0100007F:2253 "
  check "$v users added" "$(docker exec $c sh -c 'getent passwd | cut -d: -f1 | grep -vxF -f /root/users')" "zeconnect"
  check "$v units added" "$(docker exec $c sh -c 'ls /etc/systemd/system | grep -vxF -f /root/units | tr "\n" " "')" \
    "zeconnect-cert.service zeconnect-cert.timer zeconnect-mailbox.service zeconnect-tls-front.service "
  check "$v mailbox front has no upload budget" "$(docker exec $c sh -c 'grep "^ExecStart=" /etc/systemd/system/zeconnect-tls-front.service')" \
    "ExecStart=/opt/zeconnect/bin/zeconnect-tls-front 0.0.0.0:8443 127.0.0.1:8787 --cert /opt/zeconnect/var/tls/cert.pem --key /opt/zeconnect/var/tls/key.pem"
  check "$v store file is the mailbox's alone" "$(docker exec $c stat -c '%a %U' /opt/zeconnect/var/frames)" "600 zeconnect"
  check "$v store key is the mailbox's alone" "$(docker exec $c stat -c '%a %U %s' /opt/zeconnect/var/store.key)" "600 zeconnect 32"
  # A restart loads the store under the kept key instead of emptying it.
  docker exec $c systemctl restart zeconnect-mailbox
  sleep 2
  check "$v first start makes the store key" "$(docker exec $c sh -c 'journalctl -u zeconnect-mailbox -o cat --no-pager | grep -c "kept across restarts, a new store key"')" 1
  check "$v restart keeps the store" "$(docker exec $c sh -c 'journalctl -u zeconnect-mailbox -o cat --no-pager | tail -n 5 | grep -c "kept across restarts, 0 held again, 0 expired, 0 unopened"')" 1
  check "$v restart keeps the store file's header" "$(docker exec $c sh -c 'head -c 16 /opt/zeconnect/var/frames')" "zeconnect-store1"
  check "$v timer active" "$(docker exec $c systemctl is-active zeconnect-cert.timer)" active
  # Each process's own view of the secrets (its mount namespace through /proc/PID/root).
  seen() { docker exec $c sh -c "p=\$(systemctl show -p MainPID --value $1); wc -c < /proc/\$p/root$2 2>/dev/null || echo none"; }
  check "$v token readable on the host" "$(docker exec $c sh -c 'wc -c < /opt/zeconnect/cloudflare.token')" 11
  check "$v mailbox cannot read the token" "$(seen zeconnect-mailbox /opt/zeconnect/cloudflare.token)" 0
  check "$v mailbox cannot read the TLS key" "$(seen zeconnect-mailbox /opt/zeconnect/var/tls/key.pem)" none
  check "$v front cannot read the token" "$(seen zeconnect-tls-front /opt/zeconnect/cloudflare.token)" 0
  check "$v front cannot read the gateway seed" "$(seen zeconnect-tls-front /opt/zeconnect/var/gateway.seed)" 0
  check "$v front cannot read the store key" "$(seen zeconnect-tls-front /opt/zeconnect/var/store.key)" 0
  check "$v front reads its key" "$(seen zeconnect-tls-front /opt/zeconnect/var/tls/key.pem | grep -c '^[1-9]')" 1
  check "$v nginx files unchanged" "$(code $c md5sum -c --quiet /root/nginx.md5)" 0
  check "$v nginx not restarted" "$(code $c sh -c '[ "$(pidof nginx)" = "$(cat /root/nginx.pid)" ]')" 0
  docker exec $c sh -c 'printf "[Service]\nExecStart=/bin/true\n" > /etc/systemd/system/zeconnect-cert.timer'
  check "$v foreign unit of the same name refused" "$(code $c /root/kit/install.sh mailbox mailbox.example.org)" 2
  docker exec $c /root/kit/uninstall.sh >/dev/null 2>&1 || true
  check "$v foreign unit left by uninstall" "$(code $c test -e /etc/systemd/system/zeconnect-cert.timer)" 0
  docker exec $c rm /etc/systemd/system/zeconnect-cert.timer
  check "$v uninstall: no /opt/zeconnect" "$(code $c test -e /opt/zeconnect)" 1
  check "$v uninstall: no user" "$(code $c id zeconnect)" 1
  check "$v uninstall: no units" "$(docker exec $c sh -c 'ls /etc/systemd/system | grep -c zeconnect' || true)" 0
  check "$v uninstall: listeners as before" "$(docker exec $c sh -c 'awk "\$4==\"0A\"{print \$2}" /proc/net/tcp | sort -u | cmp -s - /root/listen && echo same')" same
}
for v in 24.04 22.04; do
  c="zc-test-m${v%%.*}"
  if start "$c" "$v"; then mailbox_lane "$c" "$v"; else fails=$((fails + 1)); fi
  docker rm -f "$c" >/dev/null 2>&1 || true
done

start zc-test-22 22.04 || exit 1
docker exec -d zc-test-22 openssl s_server -quiet -accept 8443 -cert /ca/ca.pem -key /ca/ca.key
sleep 2
docker exec zc-test-22 /root/kit/install.sh mailbox mailbox.example.org >/dev/null 2>&1 && r=0 || r=$?
check "22.04 8443 held by another process refused" "$r" 2
docker exec zc-test-22 pkill -x openssl || true
check "22.04 relay missing token stops with 3" "$(code zc-test-22 /root/kit/install.sh relay relay.zeconnect-test.invalid mailbox.zeconnect-test.invalid)" 3
put_token zc-test-22
check "22.04 relay with unreachable mailbox refused" "$(code zc-test-22 /root/kit/install.sh relay relay.zeconnect-test.invalid mailbox.zeconnect-test.invalid)" 2
check "22.04 relay front has the upload budget" "$(docker exec zc-test-22 sh -c 'grep -c "^ExecStart=.* --upload-rate 262144$" /etc/systemd/system/zeconnect-tls-front.service')" 1
check "22.04 relay runs as zeconnect" "$(docker exec zc-test-22 ps -o user= -C zeconnect-ohttp-relay | tr -d ' \n')" "zeconnect"
check "22.04 nginx not restarted" "$(code zc-test-22 sh -c '[ "$(pidof nginx)" = "$(cat /root/nginx.pid)" ]')" 0

echo "$fails failed"
[ "$fails" -eq 0 ]
