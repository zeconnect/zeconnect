#!/usr/bin/env bash
# Builds zeconnect_ffi for the host (flutter test), Android and iOS, and
# generates the Dart binding, into a Flutter app's tree:
#
#   APP_DIR=<flutter app> tools/build-native.sh [host|android|ios|dart|all|check]
#   tools/build-native.sh package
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
# needs no APP_DIR. A wallet app that uses the package links the package's
# binding, never one of its own, so its native libraries are built with
#   APP_DIR=<wallet app> BINDING_DIR=<this repo>/dart/zeconnect_wallet/lib/src/ffi \
#     tools/build-native.sh all
# and `check` then covers the package's binding and the app's libraries.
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
# Prerequisites: rustup targets for what is built (aarch64-apple-ios,
# aarch64-apple-ios-sim; aarch64-linux-android, armv7-linux-androideabi,
# x86_64-linux-android, i686-linux-android), Android NDK 28.2.13676358 at the
# default SDK path or ANDROID_NDK_HOME, Xcode for iOS. uniffi-bindgen-dart
# 0.1.3 is installed into ~/.local/share/zeconnect-tools on first use
# (UNIFFI_BINDGEN_DART overrides).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Cargo builds where this script reads, copies and stamps.
export CARGO_TARGET_DIR="$here/target"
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
  local dirs=("$here/target/$profile" "$binding")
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

build() { (cd "$here" && cargo build --quiet ${pflag[@]+"${pflag[@]}"} ${features[@]+"${features[@]}"} "$@"); }

host() {
  build
  mark "$here/target/$profile"
  echo "host: $here/target/$profile/libzeconnect_ffi.dylib"
}

dart() {
  build
  mark "$here/target/$profile"
  [ -x "$generator" ] || cargo install uniffi-bindgen-dart --version 0.1.3 --locked \
    --root "$HOME/.local/share/zeconnect-tools" --quiet
  mkdir -p "$binding"
  # --crate: without it the generator looks up ffi_uniffi_<name>_* symbols.
  (cd "$here" && "$generator" generate --crate zeconnect_ffi \
    --out-dir "$binding" "target/$profile/libzeconnect_ffi.dylib")
  mark "$binding"
  echo "dart: $binding/zeconnect_ffi.dart"
}

android() {
  local bin="$ndk/toolchains/llvm/prebuilt/darwin-x86_64/bin"
  [ -d "$bin" ] || { echo "no Android NDK at $ndk: set ANDROID_NDK_HOME" >&2; exit 2; }
  local line
  for line in $(android_abis); do
    local target abi clang upper
    target="$(echo "$line" | cut -d: -f1)" abi="$(echo "$line" | cut -d: -f2)" clang="$(echo "$line" | cut -d: -f3)"
    upper="$(echo "$target" | tr 'a-z-' 'A-Z_')"
    env "CARGO_TARGET_${upper}_LINKER=$bin/${clang}${api}-clang" \
        "CC_${target//-/_}=$bin/${clang}${api}-clang" \
        "AR_${target//-/_}=$bin/llvm-ar" \
      bash -c "cd '$here' && cargo build --quiet ${pflag[*]+${pflag[*]}} ${features[*]+${features[*]}} --target $target --lib"
    mkdir -p "$app/android/app/src/main/jniLibs/$abi"
    cp "$here/target/$target/$profile/libzeconnect_ffi.so" "$app/android/app/src/main/jniLibs/$abi/"
    mark "$app/android/app/src/main/jniLibs/$abi"
    echo "android: jniLibs/$abi/libzeconnect_ffi.so"
  done
}

ios() {
  for pair in aarch64-apple-ios-sim:iphonesimulator aarch64-apple-ios:iphoneos; do
    local target="${pair%%:*}" plat="${pair##*:}"
    build --target "$target" --lib
    mkdir -p "$app/ios/rust/$plat"
    cp "$here/target/$target/$profile/libzeconnect_ffi.a" "$app/ios/rust/$plat/"
    mark "$app/ios/rust/$plat"
    echo "ios: ios/rust/$plat/libzeconnect_ffi.a"
  done
}

cmd="${1:-all}"
case "$cmd" in
  host|package) ;;
  *) need_app ;;
esac
case "$cmd" in
  host) host ;;
  package) app=""; binding="$package_binding"; host; dart; check ;;
  dart) dart ;;
  android) android ;;
  ios) ios ;;
  all) host; dart; android; ios; check ;;
  check) check ;;
  *) echo "usage: $0 [host|android|ios|dart|all|check|package]" >&2; exit 2 ;;
esac
