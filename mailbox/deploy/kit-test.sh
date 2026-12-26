#!/usr/bin/env bash
# Tests build.sh, fetch-lego.sh, kit-sums.sh and push.sh without Docker, a
# network or a server: a copy of them runs with stand-ins for cargo, rustup,
# docker, git, gh, ssh and scp first on PATH. The kit's binaries are then
# text files and install.sh is never run; test.sh tests that on Ubuntu.
#
# Checks: a lego version without a recorded SHA-256 is refused before any
# download or build; an archive other than the recorded one is refused; the
# version build.sh takes by default is recorded; the kit's SHA256SUMS covers
# every file in it; push.sh runs install.sh for a kit that arrived whole and
# not for one with any file changed, missing or added, or left out of
# SHA256SUMS.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
has() { if grep -qF -- "$2" "$1"; then echo yes; else echo no; fi; }

mkdir -p "$t/bin" "$t/r/mailbox" "$t/r/tls-front" "$t/clang" "$t/server" "$t/lego"
cp -R "$here" "$t/r/mailbox/deploy"
d="$t/r/mailbox/deploy" out="$t/r/mailbox/target/deploy" log="$t/log"
export KIT_TEST="$t" PATH="$t/bin:$PATH" CLANG="$t/clang/clang"
stub() { cat > "$1"; chmod +x "$1"; }
stub "$t/clang/clang" <<< '#!/bin/sh'
stub "$t/clang/llvm-ar" <<< '#!/bin/sh'
stub "$t/bin/rustup" <<< '#!/bin/sh'
stub "$t/bin/git" <<< '#!/bin/sh'
stub "$t/bin/docker" <<'STUB'
#!/bin/sh
echo docker >> "$KIT_TEST/log"
mkdir -p "$KIT_TEST/r/mailbox/target/musl-sysroot/usr/lib"
echo crt > "$KIT_TEST/r/mailbox/target/musl-sysroot/usr/lib/crt1.o"
STUB
stub "$t/bin/cargo" <<'STUB'
#!/bin/sh
echo cargo >> "$KIT_TEST/log"
r=target/x86_64-unknown-linux-musl/release; mkdir -p "$r"
for b in zeconnect-mailbox zeconnect-ohttp-relay zeconnect-tls-front; do echo "$b" > "$r/$b"; done
STUB
# gh release download vVERSION -R go-acme/lego -D DIR -p ARCHIVE
stub "$t/bin/gh" <<'STUB'
#!/bin/sh
echo "gh $*" >> "$KIT_TEST/log"
[ "$1 $2 $4 $5 $6 $8" = "release download -R go-acme/lego -D -p" ] || exit 9
cp "$KIT_TEST/lego/archive" "$7/$9"
STUB
# The server is $t/server; what stands for /root/zeconnect-deploy is there.
stub "$t/bin/ssh" <<'STUB'
#!/bin/bash
shift
case "$*" in
  *install.sh*) echo "$*" >> "$KIT_TEST/log" ;;
  *) bash -c "${*//\/root/$KIT_TEST/server}" ;;
esac
STUB
stub "$t/bin/scp" <<'STUB'
#!/bin/bash
to="${@: -1}"; set -- "${@:1:$#-1}"; shift 2
cp -R "$@" "$KIT_TEST/server/zeconnect-deploy/"
[ "$to" = root@server:/root/zeconnect-deploy/ ] || exit 9
cd "$KIT_TEST/server/zeconnect-deploy" && eval "${TAMPER:-:}"
STUB

version="$(sed -n 's/^LEGO_VERSION="${LEGO_VERSION:-\(.*\)}"$/\1/p' "$here/build.sh")"
name="lego_v${version}_linux_amd64.tar.gz"
check "build.sh's lego version is recorded" "$(grep -cE "^[0-9a-f]{64}  ${name//./\\.}$" "$here/lego.sha256")" 1

# run WANT-CODE NAME CMD...: CMD's exit code; its output is in $t/out.
run() { local want="$1" name="$2" rc=0; shift 2; : > "$log"; "$@" > "$t/out" 2>&1 || rc=$?; check "$name" "$rc" "$want"; }

echo lego > "$t/lego/lego"
tar -czf "$t/lego/archive" -C "$t/lego" lego
for v in 5.6.1 "$version " "5.6*" ""; do
  run 2 "lego '$v' without a recorded SHA-256 refused" "$d/fetch-lego.sh" "$v" "$t/lego"
  check "lego '$v': says why" "$(has "$t/out" 'no SHA-256')" yes
  check "lego '$v': nothing downloaded" "$(cat "$log")" ""
done
run 2 "build.sh refuses an unrecorded lego version" env LEGO_VERSION=5.6.1 "$d/build.sh"
check "build.sh: before it downloads or builds" "$(cat "$log")" ""
run 1 "build.sh refuses an archive other than the recorded one" "$d/build.sh"
check "build.sh: names both digests" "$(has "$t/out" 'not the recorded')" yes
check "build.sh: before it builds" "$(grep -vc '^gh ' "$log" || true)" 0
check "build.sh: makes no kit" "$([ -e "$out" ] && echo yes || echo no)" no

# The stand-in archive recorded as the release's.
echo "$(shasum -a 256 < "$t/lego/archive" | cut -d' ' -f1)  $name" > "$d/lego.sha256"
run 0 "build.sh with the recorded archive" "$d/build.sh"
check "the kit's lego is the archive's" "$(cat "$out/lego")" lego
kit="$(cd "$out" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)"
check "SHA256SUMS lists every file of the kit" "$(sed 's/^[0-9a-f]*  //' "$out/SHA256SUMS")" "$(grep -vx SHA256SUMS <<< "$kit")"
# What install.sh takes from its own directory, for either role.
for f in install.sh zeconnect-mailbox zeconnect-ohttp-relay zeconnect-tls-front lego zeconnect-cert-deploy \
  units/zeconnect-mailbox.service units/zeconnect-ohttp-relay.service units/zeconnect-tls-front.service \
  units/zeconnect-cert.service units/zeconnect-cert.timer; do
  check "SHA256SUMS lists $f" "$(grep -c "^[0-9a-f]\{64\}  $f\$" "$out/SHA256SUMS")" 1
done

push=("$d/push.sh" root@server mailbox mailbox.example.org 192.0.2.10)
run 0 "push of a whole kit" "${push[@]}"
check "push: install.sh runs with its arguments" "$(cat "$log")" "/root/zeconnect-deploy/install.sh mailbox mailbox.example.org 192.0.2.10"
refused() { # NAME TAMPER
  run 1 "push: $1 refused" env TAMPER="$2" "${push[@]}"
  check "push: $1: install.sh not run" "$(cat "$log")" ""
}
while IFS= read -r f; do refused "changed $f" "echo x >> '$f'"; done <<< "$kit"
refused "missing unit" "rm units/zeconnect-cert.timer"
refused "added unit" "echo x > units/zeconnect-extra.service"
refused "added link" "ln -s /etc/passwd units/link"
refused "install.sh changed and left out of SHA256SUMS" "echo x >> install.sh; grep -v install.sh SHA256SUMS > s; mv s SHA256SUMS"
refused "no SHA256SUMS" "rm SHA256SUMS"
refused "SHA256SUMS of the binaries alone" "grep -E '  (zeconnect-(mailbox|ohttp-relay|tls-front)|lego)\$' SHA256SUMS > s; mv s SHA256SUMS"

echo "$fails failed"
[ "$fails" -eq 0 ]
