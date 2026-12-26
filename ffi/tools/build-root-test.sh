#!/usr/bin/env bash
# Tests that build-native.sh builds a release only in a directory no other
# user can have prepared (private-dir.sh). A copy of the scripts runs with
# its build root moved from /tmp to a scratch directory and a stand-in for
# cargo, which records that the build got that far and stops it.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
t="$(cd "$(mktemp -d)" && pwd -P)"; trap 'rm -rf "$t"' EXIT
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fails=$((fails + 1)); fi; }
mode() { python3 -I -c 'import os, sys; print(f"{os.lstat(sys.argv[1]).st_mode & 0o7777:o}")' "$1"; }

fixed=/tmp/zeconnect-native-release
check "the build root is the fixed path" "$(grep -c "^ *build_root=$fixed\$" "$here/build-native.sh")" 1
mkdir -p "$t/r/ffi/tools" "$t/r/ffi/src" "$t/r/core/src" "$t/r/dart/zeconnect_wallet" "$t/bin"
cp "$here"/private-dir.sh "$t/r/ffi/tools/"
sed "s|^\( *build_root=\)$fixed\$|\1$t/root|" "$here/build-native.sh" > "$t/r/ffi/tools/build-native.sh"
chmod +x "$t/r/ffi/tools/build-native.sh"
echo "version: 1.2.3" > "$t/r/dart/zeconnect_wallet/pubspec.yaml"
echo "// core" > "$t/r/core/src/lib.rs"
printf '#!/bin/sh\necho "$PWD" > "%s/built"\nexit 42\n' "$t" > "$t/bin/cargo"
chmod +x "$t/bin/cargo"

# build: runs a release build; `built` when it reached cargo in the build
# root, else its exit code. Its output is in $t/out.
build() {
  local rc=0
  rm -f "$t/built"
  PATH="$t/bin:$PATH" "$t/r/ffi/tools/build-native.sh" "${1:-release}" > "$t/out" 2>&1 || rc=$?
  if [ "$rc" = 42 ] && [ "$(cat "$t/built" 2>/dev/null)" = "$t/root/src/ffi" ]; then echo built; else echo "$rc"; fi
}
says() { if grep -qF -- "$1" "$t/out"; then echo yes; else echo no; fi; }

for cmd in release release-check stage; do
  check "$cmd: no root: builds" "$(umask 000; build $cmd)" built
  check "$cmd: the root is the user's alone" "$(mode "$t/root")" 700
  check "$cmd: the sources are copied there" "$(cat "$t/root/src/core/src/lib.rs")" "// core"
  check "$cmd: the lock is gone" "$([ -e "$t/root/lock" ] && echo yes || echo no)" no
  check "$cmd: again in its own root: builds" "$(build $cmd)" built
  chmod 755 "$t/root"
  check "$cmd: own root others can read: builds" "$(build $cmd)" built
  check "$cmd: and closes it" "$(mode "$t/root")" 700
  for m in 770 707 720 702 1777; do
    chmod "$m" "$t/root"
    check "$cmd: root of mode $m refused" "$(build $cmd)" 1
    check "$cmd: root of mode $m: says why" "$(says 'is writable by its group or others')" yes
    check "$cmd: root of mode $m: left as it was" "$(mode "$t/root")" "$m"
  done
  rm -rf "$t/root"; mkdir "$t/elsewhere"
  for to in "$t/elsewhere" "$t/nowhere"; do
    ln -s "$to" "$t/root"
    check "$cmd: root a symlink to ${to##*/} refused" "$(build $cmd)" 1
    check "$cmd: root a symlink to ${to##*/}: says why" "$(says 'is a symlink')" yes
    rm "$t/root"
  done
  check "$cmd: nothing written through the symlinks" "$(ls "$t/elsewhere"; ls -d "$t/nowhere" 2>/dev/null)" ""
  rmdir "$t/elsewhere"
  : > "$t/root"
  check "$cmd: root a file refused" "$(build $cmd)" 1
  rm "$t/root"; mkdir "$t/root"; mkdir "$t/root/lock"
  check "$cmd: a held lock refused" "$(build $cmd)" 1
  check "$cmd: a held lock: says why" "$(says 'another release build is running')" yes
  check "$cmd: a held lock is left" "$([ -d "$t/root/lock" ] && echo yes || echo no)" yes
  rmdir "$t/root/lock"; ln -s "$t" "$t/root/lock"
  check "$cmd: a lock that is a symlink refused" "$(build $cmd)" 1
  rm -rf "$t/root"
done

# Another user's directory: /usr is root's and only root can write in it.
if [ "$(id -u)" -ne 0 ]; then
  rc=0; "$here/private-dir.sh" /usr > "$t/out" 2>&1 || rc=$?
  check "another user's directory refused" "$rc" 1
  check "another user's directory: says why" "$(says 'belongs to user 0')" yes
else
  echo "not run as root: another user's directory"
fi

echo "$fails failed"
[ "$fails" -eq 0 ]
