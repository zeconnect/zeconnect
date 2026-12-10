#!/usr/bin/env bash
# Builds the deploy directory mailbox/target/deploy/: static x86_64 Linux
# (musl) binaries of zeconnect-mailbox, zeconnect-ohttp-relay and
# zeconnect-tls-front, lego LEGO_VERSION checked against its release's
# checksum file, and the files install.sh needs, with SHA256SUMS and SOURCE.
#
# Cross-compiles on the development machine: CLANG is any LLVM clang with
# the X86 target (the Android NDK's works), and the musl headers come from
# Alpine's signed x86_64 musl-dev package, fetched by a native-arch Alpine
# container into target/musl-sysroot. Linking uses rust-lld and Rust's own
# musl start files.
set -euo pipefail
LEGO_VERSION="${LEGO_VERSION:-5.6.0}"
ALPINE="${ALPINE:-3.20}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
out="$root/mailbox/target/deploy"
sys="$root/mailbox/target/musl-sysroot"
T=x86_64-unknown-linux-musl
: "${CLANG:=$(ls -d "$HOME"/Library/Android/sdk/ndk/*/toolchains/llvm/prebuilt/*/bin 2>/dev/null | tail -1)/clang}"
[ -x "$CLANG" ] || { echo "set CLANG to an LLVM clang" >&2; exit 2; }
llvm_ar="$(dirname "$CLANG")/llvm-ar"
[ -x "$llvm_ar" ] || { echo "$llvm_ar not found beside CLANG" >&2; exit 2; }

if ! [ -s "$sys/usr/lib/crt1.o" ]; then
  rm -rf "$sys"; mkdir -p "$sys"
  docker run --rm -v "$sys:/out" "alpine:$ALPINE" sh -c "
    set -e
    mkdir -p /out/etc/apk/keys
    cp /usr/share/apk/keys/x86_64/* /out/etc/apk/keys/
    apk add -q -U --arch x86_64 --root /out --initdb --no-scripts \
      --repository https://dl-cdn.alpinelinux.org/alpine/v$ALPINE/main musl-dev"
fi

rustup target add "$T" >/dev/null
export CC_x86_64_unknown_linux_musl="$CLANG" AR_x86_64_unknown_linux_musl="$llvm_ar"
export CFLAGS_x86_64_unknown_linux_musl="--target=x86_64-linux-musl --sysroot=$sys"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
(cd "$root/mailbox" && cargo build -q --release --locked --target "$T" --bins)
(cd "$root/tls-front" && cargo build -q --release --locked --target "$T")

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
(cd "$work" &&
  gh release download "v$LEGO_VERSION" -R go-acme/lego \
    -p "lego_v${LEGO_VERSION}_linux_amd64.tar.gz" -p "lego_${LEGO_VERSION}_checksums.txt" &&
  grep "  lego_v${LEGO_VERSION}_linux_amd64.tar.gz\$" "lego_${LEGO_VERSION}_checksums.txt" | shasum -a 256 -c - &&
  tar -xzf "lego_v${LEGO_VERSION}_linux_amd64.tar.gz" lego)

rm -rf "$out"; mkdir -p "$out/units"
cp "$root/mailbox/target/$T/release/zeconnect-mailbox" \
   "$root/mailbox/target/$T/release/zeconnect-ohttp-relay" \
   "$root/tls-front/target/$T/release/zeconnect-tls-front" \
   "$work/lego" "$here/install.sh" "$here/uninstall.sh" "$here/zeconnect-cert-deploy" "$out/"
cp "$here"/units/* "$out/units/"
chmod 0755 "$out"/zeconnect-* "$out/lego" "$out"/*.sh
{ git -C "$root" rev-parse HEAD
  [ -z "$(git -C "$root" status --porcelain -- core mailbox tls-front deny.toml)" ] || echo dirty
  echo "lego $LEGO_VERSION"; } > "$out/SOURCE"
(cd "$out" && shasum -a 256 zeconnect-mailbox zeconnect-ohttp-relay zeconnect-tls-front lego) | tee "$out/SHA256SUMS"
