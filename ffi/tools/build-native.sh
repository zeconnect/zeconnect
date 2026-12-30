#!/usr/bin/env bash
# Builds zeconnect_ffi for the host (flutter test), Android and iOS, and
# generates the Dart binding, into a Flutter app's tree:
#
#   APP_DIR=<flutter app> tools/build-native.sh [host|android|ios|dart|all|check]
#   tools/build-native.sh [package|stage|release|release-check|stamp]
#
#   <APP_DIR>/lib/src/ffi/zeconnect_ffi.dart       Dart binding (BINDING_DIR overrides)
#   <APP_DIR>/android/app/src/main/jniLibs/<abi>/   libzeconnect_ffi.so, for
#       arm64-v8a, armeabi-v7a, x86_64 and x86 (ANDROID_ABIS narrows the list)
#   <APP_DIR>/ios/rust/<iphonesimulator|iphoneos>/  libzeconnect_ffi.a
#
# `host` needs no APP_DIR. The default command is `all`.
#
# `package` builds the host library and writes the binding into the wallet
# package (dart/zeconnect_wallet/lib/src/ffi), then checks that one stamp; it
# needs no APP_DIR. A wallet app that uses the package gets the package's
# binding and, from the plugin, its native libraries (`release` below); it
# builds none into its own tree.
#
# Every artefact gets a STAMP file: a hash of the Rust sources, lock files,
# profile and features it was built from. `check` refuses when any artefact's
# stamp differs from the current sources, so a stale library or binding is
# caught before an app is built from it.
#
# PROFILE=release for a release build; it builds without the http relay
# allowance (dev-relay feature) and refuses DEV_RELAY=1. A release app also
# refuses at startup a library whose build_info() reports dev-relay or debug
# assertions.
#
# `release` builds what a wallet downloads instead of building: the release
# library (PROFILE=release, no dev-relay) for every Android ABI above, as
# jniLibs, for iOS as ZeconnectFfi.xcframework, a dynamic framework for
# devices (arm64) and the simulator (arm64, x86_64), for macOS as
# macos/ZeconnectFfi.xcframework (arm64, x86_64), and for Linux and Windows
# as <linux|windows>/<x86_64|aarch64>/<library>. It stages them in
# ffi/target/native-release/stage (the layout ZECONNECT_NATIVE_DIR takes),
# packs them as zeconnect-native-<android|linux>-<version>.tar.gz and
# zeconnect-native-<ios|macos|windows>-<version>.zip in
# ffi/target/native-release/dist, each with a BUILD file naming the source stamp and the toolchain, and pins their
# SHA-256 in dart/zeconnect_wallet/native (SHA256SUMS and BUILD). <version>
# is dart/zeconnect_wallet/pubspec.yaml's. It refuses when the package's
# Dart binding differs from the one the release library generates. It builds
# a copy of core/ and ffi/ at /tmp/zeconnect-native-release: cargo hashes the
# absolute path of core (outside ffi's workspace) into every symbol, so equal
# bytes need an equal build path. /tmp is every user's: the build makes that
# directory for its user alone, and refuses one that is a symlink, another
# user's, or writable by group or others (private-dir.sh).
# `release-check` does the same without pinning, then compares: when the
# pinned BUILD names these sources and this toolchain, every hash must match.
# `stage` builds and stages, and packs, pins and compares nothing; it takes
# PROFILE (default release; debug builds with dev-relay), ANDROID_ABIS, and
# PLATFORMS, any of `android ios macos linux windows` (default: all). `linux
# windows` can also be staged on an ARM Linux machine, with LLVM's tools on
# PATH; every other build needs an Apple silicon Mac.
# `stamp` prints the stamp of PROFILE's build of these sources.
#
# Prerequisites: rustup targets for what is built (aarch64-apple-ios,
# aarch64-apple-ios-sim; aarch64-linux-android, armv7-linux-androideabi,
# x86_64-linux-android, i686-linux-android; for `release` also
# x86_64-apple-ios, aarch64-apple-darwin, x86_64-apple-darwin,
# x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu,
# x86_64-pc-windows-gnullvm, aarch64-pc-windows-gnullvm),
# Android NDK 28.2.13676358 at the
# default SDK path or ANDROID_NDK_HOME, Xcode for iOS. uniffi-bindgen-dart
# 0.1.3 is installed into ~/.local/share/zeconnect-tools on first use
# (UNIFFI_BINDGEN_DART overrides), and so are Zig and cargo-zigbuild, which
# link the Linux and Windows libraries.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
root="$(cd "$here/.." && pwd)"
cmd="${1:-all}"
release_out="$here/target/native-release"
# Cargo builds where this script reads, copies and stamps. A release build
# has its own target directory: its path remapping changes every crate's
# flags, and would otherwise rebuild the development libraries.
case "$cmd" in
  release|release-check|stage)
    if [ "$cmd" != stage ] && [ "${PROFILE:-release}" != "release" ]; then
      echo "$cmd builds PROFILE=release only" >&2; exit 2
    fi
    if [ "$cmd" != stage ] && [ -n "${ANDROID_ABIS:-}" ]; then
      echo "$cmd builds every ABI: unset ANDROID_ABIS" >&2; exit 2
    fi
    if [ "$cmd" != stage ] && [ -n "${PLATFORMS:-}" ]; then
      echo "$cmd builds every platform: unset PLATFORMS" >&2; exit 2
    fi
    export PROFILE="${PROFILE:-release}"
    build_root=/tmp/zeconnect-native-release
    build_dir="$build_root/src/ffi"
    export CARGO_TARGET_DIR="$build_root/target"
    # Paths in panic locations name no machine: the build copy and cargo's
    # registry are remapped (rustc's own sources are /rustc/<hash> already).
    cargo_home="${CARGO_HOME:-$HOME/.cargo}"
    export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$build_root/src=/zeconnect"$'\x1f'"--remap-path-prefix=$cargo_home=/cargo"
    ;;
  *) export CARGO_TARGET_DIR="$here/target" ;;
esac
# Where cargo runs: this checkout, or the release's build copy.
build_dir="${build_dir:-$here}"
app="${APP_DIR:-}"
need_app() {
  if [ -z "$app" ] || [ ! -f "$app/pubspec.yaml" ]; then
    echo "APP_DIR must name a Flutter app (a directory with pubspec.yaml)" >&2
    exit 2
  fi
  app="$(cd "$app" && pwd)"
  binding="${BINDING_DIR:-$app/lib/src/ffi}"
}
package_binding="$here/../dart/zeconnect_wallet/lib/src/ffi"
profile="${PROFILE:-debug}"
# dev-relay (an http relay for a local mailbox) is on by default for debug
# builds, off for release, and refused with a release build.
dev_relay="${DEV_RELAY:-$([ "$profile" = "release" ] && echo 0 || echo 1)}"
if [ "$profile" = "release" ] && [ "$dev_relay" = "1" ]; then
  echo "DEV_RELAY=1 is refused with PROFILE=release" >&2
  exit 2
fi
features=()
[ "$dev_relay" = "1" ] && features=(--features dev-relay)
pflag=()
[ "$profile" = "release" ] && pflag=(--release)
generator="${UNIFFI_BINDGEN_DART:-$HOME/.local/share/zeconnect-tools/bin/uniffi-bindgen-dart}"
ndk="${ANDROID_NDK_HOME:-$HOME/Library/Android/sdk/ndk/28.2.13676358}"
api=24
# rust target : jniLibs ABI : NDK clang prefix
abis_all="aarch64-linux-android:arm64-v8a:aarch64-linux-android
armv7-linux-androideabi:armeabi-v7a:armv7a-linux-androideabi
x86_64-linux-android:x86_64:x86_64-linux-android
i686-linux-android:x86:i686-linux-android"
android_abis() {
  local want="${ANDROID_ABIS:-arm64-v8a armeabi-v7a x86_64 x86}" line abi
  while IFS= read -r line; do
    abi="$(echo "$line" | cut -d: -f2)"
    case " $want " in *" $abi "*) echo "$line" ;; esac
  done <<< "$abis_all"
}

stamp() {
  (cd "$here/.." && find core/src ffi/src -type f -name '*.rs' -print0 | sort -z \
    | xargs -0 shasum -a 256; shasum -a 256 core/Cargo.toml core/Cargo.lock ffi/Cargo.toml ffi/Cargo.lock;
    echo "$profile ${features[*]+${features[*]}}") | shasum -a 256 | cut -d' ' -f1
}
mark() { stamp > "$1/STAMP"; }

check() {
  local want bad=0
  want="$(stamp)"
  local dirs=("$CARGO_TARGET_DIR/$profile" "$binding")
  if [ -n "$app" ]; then
    local line
    for line in $(android_abis); do
      dirs+=("$app/android/app/src/main/jniLibs/$(echo "$line" | cut -d: -f2)")
    done
    dirs+=("$app/ios/rust/iphonesimulator" "$app/ios/rust/iphoneos")
  fi
  for d in "${dirs[@]}"; do
    if [ "$(cat "$d/STAMP" 2>/dev/null)" != "$want" ]; then
      echo "stale or missing: $d" >&2
      bad=1
    fi
  done
  [ "$bad" = 0 ] && echo "native artefacts match sources ($want)"
  return "$bad"
}

build() { (cd "$build_dir" && cargo build --quiet ${pflag[@]+"${pflag[@]}"} ${features[@]+"${features[@]}"} "$@"); }

host() {
  build
  mark "$CARGO_TARGET_DIR/$profile"
  echo "host: $CARGO_TARGET_DIR/$profile/libzeconnect_ffi.dylib"
}

dart() {
  build
  mark "$CARGO_TARGET_DIR/$profile"
  [ -x "$generator" ] || cargo install uniffi-bindgen-dart --version 0.1.3 --locked \
    --root "$HOME/.local/share/zeconnect-tools" --quiet
  mkdir -p "$binding"
  # --crate: without it the generator looks up ffi_uniffi_<name>_* symbols.
  (cd "$here" && "$generator" generate --crate zeconnect_ffi \
    --out-dir "$binding" "$CARGO_TARGET_DIR/$profile/libzeconnect_ffi.dylib")
  mark "$binding"
  echo "dart: $binding/zeconnect_ffi.dart"
}

# android_into DIR: libzeconnect_ffi.so for each ABI into DIR/<abi>/.
android_into() {
  local out="$1" bin="$ndk/toolchains/llvm/prebuilt/darwin-x86_64/bin"
  [ -d "$bin" ] || { echo "no Android NDK at $ndk: set ANDROID_NDK_HOME" >&2; exit 2; }
  local line
  for line in $(android_abis); do
    local target abi clang upper
    target="$(echo "$line" | cut -d: -f1)" abi="$(echo "$line" | cut -d: -f2)" clang="$(echo "$line" | cut -d: -f3)"
    upper="$(echo "$target" | tr 'a-z-' 'A-Z_')"
    env "CARGO_TARGET_${upper}_LINKER=$bin/${clang}${api}-clang" \
        "CC_${target//-/_}=$bin/${clang}${api}-clang" \
        "AR_${target//-/_}=$bin/llvm-ar" \
      bash -c "cd '$build_dir' && cargo build --quiet ${pflag[*]+${pflag[*]}} ${features[*]+${features[*]}} --target $target --lib"
    mkdir -p "$out/$abi"
    cp "$CARGO_TARGET_DIR/$target/$profile/libzeconnect_ffi.so" "$out/$abi/"
    mark "$out/$abi"
    echo "android: jniLibs/$abi/libzeconnect_ffi.so"
  done
}
android() { android_into "$app/android/app/src/main/jniLibs"; }

ios() {
  for pair in aarch64-apple-ios-sim:iphonesimulator aarch64-apple-ios:iphoneos; do
    local target="${pair%%:*}" plat="${pair##*:}"
    build --target "$target" --lib
    mkdir -p "$app/ios/rust/$plat"
    cp "$CARGO_TARGET_DIR/$target/$profile/libzeconnect_ffi.a" "$app/ios/rust/$plat/"
    mark "$app/ios/rust/$plat"
    echo "ios: ios/rust/$plat/libzeconnect_ffi.a"
  done
}

# ---- release: the libraries a wallet downloads ----------------------------

pkg="$root/dart/zeconnect_wallet"
# The frameworks' minimum systems; the plugin's podspecs and Package.swift
# files declare the same platforms.
ios_min=15.0
macos_min=12.0
# The oldest glibc the Linux library runs on (Ubuntu 20.04 has 2.31, Debian 10
# has 2.28).
glibc_min=2.28
platforms="${PLATFORMS:-android ios macos linux windows}"
for p in $platforms; do
  case "$p" in android|ios|macos|linux|windows) ;; *) echo "PLATFORMS: no platform $p" >&2; exit 2 ;; esac
done
wants() { case " $platforms " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
stage="$release_out/stage"
dist="$release_out/dist"

release_version() {
  local v
  v="$(sed -n 's/^version: *\([^ #]*\).*/\1/p' "$pkg/pubspec.yaml")"
  [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || {
    echo "no version in $pkg/pubspec.yaml" >&2; exit 2; }
  echo "$v"
}

# ios_slice TARGET: the release cdylib for TARGET, named as the framework's
# binary is loaded.
ios_slice() {
  (cd "$build_dir" && IPHONEOS_DEPLOYMENT_TARGET="$ios_min" cargo rustc --quiet \
    ${pflag[@]+"${pflag[@]}"} ${features[@]+"${features[@]}"} --lib --crate-type cdylib --target "$1" \
    -- -C "link-arg=-Wl,-install_name,@rpath/ZeconnectFfi.framework/ZeconnectFfi")
  echo "$CARGO_TARGET_DIR/$1/$profile/libzeconnect_ffi.dylib"
}

# ios_framework DIR PLATFORM DYLIB...: DIR/ZeconnectFfi.framework, its
# binary the DYLIBs (one per architecture) for PLATFORM.
ios_framework() {
  local fw="$1/ZeconnectFfi.framework" plat="$2" version
  shift 2
  version="$(release_version)"
  version="${version%%[-+]*}"
  mkdir -p "$fw"
  lipo -create "$@" -output "$fw/ZeconnectFfi"
  sed -e "s/@PLATFORM@/$plat/" -e "s/@VERSION@/$version/" -e "s/@MIN@/$ios_min/" \
    "$here/tools/Info.plist.in" > "$fw/Info.plist"
}

# macos_slice TARGET: the release cdylib for TARGET. Cargo does not rebuild
# for another MACOSX_DEPLOYMENT_TARGET alone, so the metadata names it too.
macos_slice() {
  (cd "$build_dir" && MACOSX_DEPLOYMENT_TARGET="$macos_min" cargo rustc --quiet \
    ${pflag[@]+"${pflag[@]}"} ${features[@]+"${features[@]}"} --lib --crate-type cdylib --target "$1" \
    -- -C "metadata=macos$macos_min" \
    -C "link-arg=-Wl,-install_name,@rpath/ZeconnectFfi.framework/Versions/A/ZeconnectFfi")
  echo "$CARGO_TARGET_DIR/$1/$profile/libzeconnect_ffi.dylib"
}

# macos_framework DIR DYLIB...: DIR/ZeconnectFfi.framework of the DYLIBs (one
# per architecture), with the versioned layout macOS requires.
macos_framework() {
  local fw="$1/ZeconnectFfi.framework" version
  shift
  version="$(release_version)"
  version="${version%%[-+]*}"
  mkdir -p "$fw/Versions/A/Resources"
  lipo -create "$@" -output "$fw/Versions/A/ZeconnectFfi"
  sed -e "s/@PLATFORM@/MacOSX/" -e "s/@VERSION@/$version/" -e "s/@MIN@/$macos_min/" \
    -e "s/MinimumOSVersion/LSMinimumSystemVersion/" "$here/tools/Info.plist.in" \
    > "$fw/Versions/A/Resources/Info.plist"
  ln -s A "$fw/Versions/Current"
  ln -s Versions/Current/ZeconnectFfi "$fw/ZeconnectFfi"
  ln -s Versions/Current/Resources "$fw/Resources"
}

# xcframework OUT FRAMEWORK...: one .xcframework of the frameworks.
xcframework() {
  local out="$1" fw args=()
  shift
  for fw in "$@"; do args+=(-framework "$fw"); done
  xcodebuild -create-xcframework "${args[@]}" -output "$out" > /dev/null
  # xcodebuild lists the libraries in no fixed order: sort them.
  python3 -I -c 'import plistlib, sys
p = sys.argv[1]
with open(p, "rb") as f: d = plistlib.load(f)
d["AvailableLibraries"].sort(key=lambda lib: lib["LibraryIdentifier"])
with open(p, "wb") as f: plistlib.dump(d, f, sort_keys=True)' "$out/Info.plist"
}

# Zig, the linker of the Linux and Windows libraries, and cargo-zigbuild,
# which passes it rustc's arguments: these versions, installed on first use,
# Zig only at its published SHA-256.
zig_version=0.17.1
zigbuild_version=0.25.1
tools_dir="$HOME/.local/share/zeconnect-tools"
zig_home() {
  local host sum name
  case "$(uname -sm)" in
    "Darwin arm64") host=aarch64-macos sum=75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d ;;
    "Linux aarch64") host=aarch64-linux sum=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795 ;;
    *) echo "the Linux and Windows libraries are built on an Apple silicon Mac or ARM Linux" >&2; exit 2 ;;
  esac
  name="zig-$host-$zig_version"
  if [ ! -x "$tools_dir/$name/zig" ]; then
    local tmp; mkdir -p "$tools_dir"; tmp="$(mktemp -d "$tools_dir/zig.XXXXXX")"
    curl -fsSL --retry 3 --connect-timeout 30 -o "$tmp/zig.tar.xz" \
      "https://ziglang.org/download/$zig_version/$name.tar.xz"
    if ! echo "$sum  $tmp/zig.tar.xz" | shasum -a 256 -c - > /dev/null; then
      rm -rf "$tmp"; echo "$name: SHA-256 mismatch; refused" >&2; exit 1
    fi
    tar -xJf "$tmp/zig.tar.xz" -C "$tmp"
    rm -rf "${tools_dir:?}/$name"
    mv "$tmp/$name" "$tools_dir/$name"
    rm -rf "$tmp"
  fi
  if [ "$("$tools_dir/bin/cargo-zigbuild" --version 2> /dev/null)" != "cargo-zigbuild $zigbuild_version" ]; then
    cargo install "cargo-zigbuild@$zigbuild_version" --locked --force --root "$tools_dir" --quiet
  fi
  echo "$tools_dir/$name"
}

# desktop_into DIR SYSTEM: SYSTEM's library (linux or windows) for each
# architecture, into DIR/SYSTEM/<arch>/.
desktop_into() {
  local out="$1" system="$2" zig arch target file
  zig="$(zig_home)"
  for arch in x86_64 aarch64; do
    case "$system" in
      linux) target="$arch-unknown-linux-gnu" file=libzeconnect_ffi.so ;;
      windows) target="$arch-pc-windows-gnullvm" file=zeconnect_ffi.dll ;;
    esac
    (cd "$build_dir" && PATH="$zig:$tools_dir/bin:$PATH" cargo zigbuild --quiet --locked \
      ${pflag[@]+"${pflag[@]}"} ${features[@]+"${features[@]}"} --lib \
      --target "$target$([ "$system" = linux ] && echo ".$glibc_min")")
    mkdir -p "$out/$system/$arch"
    cp "$CARGO_TARGET_DIR/$target/$profile/$file" "$out/$system/$arch/"
    echo "$system: $arch/$file"
  done
}

# minimum_is FRAMEWORK VERSION: every slice of FRAMEWORK runs from VERSION on.
minimum_is() {
  local got
  got="$(vtool -show-build "$1/ZeconnectFfi" | awk '$1 == "minos" {print $2}' | sort -u | xargs)"
  [ "$got" = "$2" ] || { echo "$1: built for system ${got:-unknown}, not $2" >&2; return 1; }
}

# The toolchain a release was built with; equal sources and an equal
# toolchain build equal archives.
toolchain() {
  echo "rustc=$(cd "$build_dir" && rustc -V)"
  if [ "$(uname -s)" = Darwin ]; then
    echo "ndk=$(sed -n 's/^Pkg.Revision = //p' "$ndk/source.properties")"
    echo "xcode=$(xcodebuild -version | tr '\n' ' ' | sed 's/ $//')"
  fi
  echo "zig=$zig_version"
  echo "zigbuild=$zigbuild_version"
  echo "zlib=$(python3 -I -c 'import zlib; print(zlib.ZLIB_RUNTIME_VERSION)')"
}

# verify_stage: every library a wallet loads is there, exports the binding's
# symbols, and loads where it is put.
verify_stage() {
  local bin="$ndk/toolchains/llvm/prebuilt/darwin-x86_64/bin" sym=uniffi_zeconnect_ffi_checksum_func_build_info
  [ "$(uname -s)" = Darwin ] || bin="$(dirname "$(command -v llvm-readobj)")"
  local line abi so align syms bad=0 abis=""
  ! wants android || abis="$(android_abis)"
  for line in $abis; do
    abi="$(echo "$line" | cut -d: -f2)" so="$stage/jniLibs/$abi/libzeconnect_ffi.so"
    # Read whole before matching: grep -q leaves the pipe early, and
    # pipefail then fails a library that has the symbol.
    syms="$("$bin/llvm-nm" -D --defined-only "$so")"
    if ! grep -qw "$sym" <<< "$syms"; then
      echo "$so: does not export $sym" >&2; bad=1
    fi
    # 16 KB pages: every LOAD segment of a 64-bit library aligned to 0x4000.
    case "$abi" in arm64-v8a|x86_64)
      align="$("$bin/llvm-readelf" -lW "$so" | awk '$1 == "LOAD" {print $NF}' | sort -u)"
      if [ "$align" != "0x4000" ]; then echo "$so: LOAD alignment $align, not 0x4000" >&2; bad=1; fi ;;
    esac
  done
  local fw n=0
  for fw in "$stage"/ZeconnectFfi.xcframework/*/ZeconnectFfi.framework; do
    [ -e "$fw/ZeconnectFfi" ] || continue
    n=$((n + 1))
    minimum_is "$fw" "$ios_min" || bad=1
    syms="$(nm -gU "$fw/ZeconnectFfi")"
    if ! grep -qw "_$sym" <<< "$syms"; then
      echo "$fw: does not export _$sym" >&2; bad=1
    fi
    if [ "$(otool -D "$fw/ZeconnectFfi" | sed -n 2p)" != "@rpath/ZeconnectFfi.framework/ZeconnectFfi" ]; then
      echo "$fw: install name is not @rpath/ZeconnectFfi.framework/ZeconnectFfi" >&2; bad=1
    fi
  done
  if wants ios && [ "$n" != 2 ]; then echo "$stage/ZeconnectFfi.xcframework: $n frameworks, not 2" >&2; bad=1; fi
  if wants macos; then
    fw="$(echo "$stage"/macos/ZeconnectFfi.xcframework/*/ZeconnectFfi.framework)"
    if [ "$(lipo -archs "$fw/ZeconnectFfi" | tr ' ' '\n' | sort | xargs)" != "arm64 x86_64" ]; then
      echo "$fw: not one framework for arm64 and x86_64" >&2; bad=1
    fi
    minimum_is "$fw" "$macos_min" || bad=1
    syms="$(nm -gU "$fw/ZeconnectFfi")"
    if ! grep -qw "_$sym" <<< "$syms"; then echo "$fw: does not export _$sym" >&2; bad=1; fi
    if otool -L "$fw/ZeconnectFfi" | sed 1d | grep -vE '^\s+(@rpath/ZeconnectFfi|/usr/lib/|/System/)|:$'; then
      echo "$fw: needs a library that macOS does not have (above)" >&2; bad=1
    fi
  fi
  local arch lib extra
  for arch in x86_64 aarch64; do
    if wants linux; then
      lib="$stage/linux/$arch/libzeconnect_ffi.so"
      syms="$("$bin/llvm-nm" -D --defined-only "$lib")"
      if ! grep -qw "$sym" <<< "$syms"; then echo "$lib: does not export $sym" >&2; bad=1; fi
      extra="$("$bin/llvm-readelf" -d "$lib" | sed -n 's/.*(NEEDED).*\[\(.*\)\].*/\1/p' \
        | grep -vE '^(libc\.so\.6|libm\.so\.6|libdl\.so\.2|libpthread\.so\.0|librt\.so\.1|libutil\.so\.1|ld-linux-(x86-64\.so\.2|aarch64\.so\.1))$' || true)"
      if [ -n "$extra" ]; then echo "$lib: needs $extra" >&2; bad=1; fi
      extra="$("$bin/llvm-readelf" -V "$lib" | grep -oE 'GLIBC_[0-9.]+' | sed 's/GLIBC_//' | sort -Vu | tail -1)"
      if [ "$(printf '%s\n' "$extra" "$glibc_min" | sort -V | tail -1)" != "$glibc_min" ]; then
        echo "$lib: needs glibc $extra, above $glibc_min" >&2; bad=1
      fi
    fi
    if wants windows; then
      lib="$stage/windows/$arch/zeconnect_ffi.dll"
      syms="$("$bin/llvm-readobj" --coff-exports "$lib")"
      if ! grep -qw "$sym" <<< "$syms"; then echo "$lib: does not export $sym" >&2; bad=1; fi
      # Windows 10 and later have these; anything else would have to be shipped.
      extra="$("$bin/llvm-readobj" --coff-imports "$lib" | sed -n 's/^ *Name: //p' | sort -fu \
        | grep -viE '^(api-ms-win-[a-z0-9-]+|kernel32|ntdll|bcrypt|bcryptprimitives|advapi32|ws2_32|userenv|ucrtbase)\.dll$' || true)"
      if [ -n "$extra" ]; then echo "$lib: needs $extra" >&2; bad=1; fi
    fi
  done
  return "$bad"
}

# sync_build_copy: core/ and ffi/ of this checkout at $build_root/src, one
# release build at a time. $build_root is this user's alone, so the lock and
# everything beside it are too.
sync_build_copy() {
  "$here/tools/private-dir.sh" "$build_root"
  if ! mkdir -m 700 "$build_root/lock" 2> /dev/null; then
    echo "$build_root/lock exists: another release build is running, or one was stopped (remove it)" >&2
    exit 1
  fi
  trap 'rmdir "$build_root/lock"' EXIT
  local d
  for d in core ffi; do
    mkdir -p "$build_root/src/$d"
    rsync -a --delete --exclude /target --exclude /fuzz "$root/$d/" "$build_root/src/$d/"
  done
}

release_build() {
  local version; version="$(release_version)"
  sync_build_copy
  rm -rf "$stage"
  mkdir -p "$stage"
  # The library the binding is generated from: the package's committed
  # binding must be the release library's.
  build
  local host_lib=libzeconnect_ffi.dylib p
  if [ "$(uname -s)" != Darwin ]; then
    host_lib=libzeconnect_ffi.so
    for p in $platforms; do
      case "$p" in
        linux|windows) ;;
        *) echo "$p is built on an Apple silicon Mac: PLATFORMS=\"linux windows\" here" >&2; exit 2 ;;
      esac
    done
  fi
  [ -x "$generator" ] || cargo install uniffi-bindgen-dart --version 0.1.3 --locked \
    --root "$HOME/.local/share/zeconnect-tools" --quiet
  rm -rf "$release_out/binding"
  "$generator" generate --crate zeconnect_ffi --out-dir "$release_out/binding" \
    "$CARGO_TARGET_DIR/$profile/$host_lib" > /dev/null
  if ! cmp -s "$release_out/binding/zeconnect_ffi.dart" "$package_binding/zeconnect_ffi.dart"; then
    echo "$package_binding/zeconnect_ffi.dart is not the binding of these sources:" \
      "run ffi/tools/build-native.sh package and commit it" >&2
    exit 1
  fi
  ! wants android || android_into "$stage/jniLibs"
  rm -rf "$release_out/ios" "$release_out/macos"
  if wants ios; then
    local dev sim_arm sim_x86
    dev="$(ios_slice aarch64-apple-ios)"
    sim_arm="$(ios_slice aarch64-apple-ios-sim)"
    sim_x86="$(ios_slice x86_64-apple-ios)"
    ios_framework "$release_out/ios/iphoneos" iPhoneOS "$dev"
    ios_framework "$release_out/ios/iphonesimulator" iPhoneSimulator "$sim_arm" "$sim_x86"
    xcframework "$stage/ZeconnectFfi.xcframework" "$release_out/ios/iphoneos/ZeconnectFfi.framework" \
      "$release_out/ios/iphonesimulator/ZeconnectFfi.framework"
  fi
  if wants macos; then
    local mac_arm mac_x86
    mac_arm="$(macos_slice aarch64-apple-darwin)"
    mac_x86="$(macos_slice x86_64-apple-darwin)"
    macos_framework "$release_out/macos" "$mac_arm" "$mac_x86"
    mkdir -p "$stage/macos"
    xcframework "$stage/macos/ZeconnectFfi.xcframework" "$release_out/macos/ZeconnectFfi.framework"
  fi
  ! wants linux || desktop_into "$stage" linux
  ! wants windows || desktop_into "$stage" windows
  { echo "version=$version"; echo "stamp=$(stamp)"; toolchain; } > "$stage/BUILD"
  verify_stage
  # A stage may be a debug or one-ABI build: only a release packs, so dist
  # holds nothing but full release archives.
  [ "$cmd" = stage ] && return
  rm -rf "$dist"
  mkdir -p "$dist"
  local android_name="zeconnect-native-android-$version.tar.gz" ios_name="zeconnect-native-ios-$version.zip"
  local macos_name="zeconnect-native-macos-$version.zip" linux_name="zeconnect-native-linux-$version.tar.gz"
  local windows_name="zeconnect-native-windows-$version.zip"
  (cd "$stage" && find jniLibs -name libzeconnect_ffi.so | python3 -I "$here/tools/pack-native.py" "$dist/$android_name" BUILD)
  (cd "$stage" && find ZeconnectFfi.xcframework -type f | python3 -I "$here/tools/pack-native.py" "$dist/$ios_name" BUILD)
  (cd "$stage/macos" && cp ../BUILD . && find ZeconnectFfi.xcframework -type f -o -type l | python3 -I "$here/tools/pack-native.py" "$dist/$macos_name" BUILD && rm BUILD)
  (cd "$stage" && find linux -name libzeconnect_ffi.so | python3 -I "$here/tools/pack-native.py" "$dist/$linux_name" BUILD)
  (cd "$stage" && find windows -name zeconnect_ffi.dll | python3 -I "$here/tools/pack-native.py" "$dist/$windows_name" BUILD)
  cp "$stage/BUILD" "$dist/BUILD"
  (cd "$dist" && shasum -a 256 "$android_name" "$ios_name" "$linux_name" "$macos_name" "$windows_name" > SHA256SUMS)
  echo "release $version: $dist"
  cat "$dist/SHA256SUMS"
}

release_pin() {
  mkdir -p "$pkg/native"
  cp "$dist/SHA256SUMS" "$dist/BUILD" "$pkg/native/"
  # SwiftPM reads the pins as literals of the plugin's Package.swift files.
  local system spm version sum
  version="$(release_version)"
  for system in ios macos; do
    spm="$pkg/$system/zeconnect_wallet/Package.swift"
    sum="$(awk -v n="zeconnect-native-$system-$version.zip" '$2 == n {print $1}' "$dist/SHA256SUMS")"
    sed -i.orig -e "s/^let nativeVersion = \".*\"\$/let nativeVersion = \"$version\"/" \
      -e "s/^let nativeChecksum = \".*\"\$/let nativeChecksum = \"$sum\"/" "$spm"
    rm -f "$spm.orig"
    if ! grep -qx "let nativeVersion = \"$version\"" "$spm" || ! grep -qx "let nativeChecksum = \"$sum\"" "$spm"; then
      echo "cannot pin $spm" >&2; exit 1
    fi
  done
  echo "pinned: $pkg/native/SHA256SUMS and BUILD, Package.swift for ios and macos"
}

# release_check: when the pinned release names these sources and this
# toolchain, the archives just built must be the pinned ones.
release_check() {
  local pinned="$pkg/native"
  if [ ! -f "$pinned/BUILD" ] || [ ! -f "$pinned/SHA256SUMS" ]; then
    echo "no pinned release: $pinned/BUILD and SHA256SUMS" >&2; return 1
  fi
  if [ "$(grep '^stamp=' "$pinned/BUILD")" != "$(grep '^stamp=' "$dist/BUILD")" ]; then
    echo "pinned release is of other sources ($(grep '^stamp=' "$pinned/BUILD"));" \
      "these build $(grep '^stamp=' "$dist/BUILD"): hashes not compared"
    return 0
  fi
  if ! diff <(grep -v '^stamp=' "$pinned/BUILD") <(grep -v '^stamp=' "$dist/BUILD"); then
    echo "same sources, other toolchain (above: < pinned, > this machine): hashes not compared"
    return 0
  fi
  if diff "$pinned/SHA256SUMS" "$dist/SHA256SUMS"; then
    echo "release artefacts match the pinned hashes"
  else
    echo "same sources and toolchain, other archives (above: < pinned, > built)" >&2
    return 1
  fi
}

case "$cmd" in
  host|package|release|release-check|stage|stamp) ;;
  *) need_app ;;
esac
case "$cmd" in
  host) host ;;
  package) app=""; binding="$package_binding"; host; dart; check ;;
  release) release_build; release_pin ;;
  stage) release_build ;;
  release-check) release_build; release_check ;;
  stamp) stamp ;;
  dart) dart ;;
  android) android ;;
  ios) ios ;;
  all) host; dart; android; ios; check ;;
  check) check ;;
  *) echo "usage: $0 [host|android|ios|dart|all|check|package|release|release-check|stage|stamp]" >&2; exit 2 ;;
esac
