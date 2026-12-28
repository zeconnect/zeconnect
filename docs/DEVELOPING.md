# Developing zeconnect

## Layout

| Path | What |
|---|---|
| `docs/` | the specifications: `CONNECT.md`, `SWAP.md`, `ACCESS.md` |
| `model/` | ProVerif model of pairing, handshake with its confirmation code and hellos, request/result, a status query/answer, rekey from either side with the tie rule, and revocation; what relay and directory operators link by pooling records; and, as a design study that is not in the protocol, a rekey that moves the mailbox (`model/run.sh`) |
| `core/` | Rust implementation (crate `zeconnect`) |
| `ffi/` | task-level uniffi binding (crate `zeconnect_ffi`) and `tools/build-native.sh` |
| `mailbox/` | mailbox directory server (crate `zeconnect_mailbox`, binary `zeconnect-mailbox`) |
| `diff/` | second implementation in Python, written from the specification, and the differential lane |
| `dart/zeconnect_wallet/` | the wallet side for Flutter |
| `web/` | the app side for web pages (WebAssembly) |
| `tls-front/` | the TLS terminator in front of the mailbox and the relay |
| `ct/` | the constant-time check run on the built binary |
| `core/fuzz/`, `mailbox/fuzz/` | cargo-fuzz targets for every parser reachable from untrusted bytes, with seed inputs |
| `deny.toml` | cargo-deny policy: advisories, licences, duplicate and banned crates, sources |

## Test

`./ci.sh` runs every lane; `CI_LANES='<pattern>' ./ci.sh` some of them. They cover:

- published vectors: NIST ACVP ML-KEM-768 (FIPS 203), the X-Wing draft vectors,
  and Wycheproof for X25519, the AEAD and HKDF
- the second implementation in Python (`diff/`), checked against the Rust core
  on generated inputs and on the published vectors
- the ProVerif models of pairing, the handshake, the session and rekey
- constant time on the compiled aarch64 binary under Valgrind (the NEON backend;
  the x86_64 AVX2 and portable backends are not checked)
- fuzzing of every parser reachable from untrusted bytes
- `cargo deny`, `cargo audit` and `cargo vet`

Mutation tests run weekly on GitHub. A development wallet and an app, each built
on this repository, have paired over zeconnect and paid requests on regtest,
testnet and, with small amounts, on mainnet.

### Fuzz targets

`offer`, `handshake_msg0`, `handshake_msg1`, `handshake_msg2`,
`session_receive`, `session_from_bytes`, `payment_request`, `payment_result`,
`request_status`, `tx_status`, `hello`, `ohttp`, `swap`, `access`, `ffi_entry` (core), and
`mailbox_path`, `mailbox_store`, `mailbox_store_file` (mailbox). Seeds are in each
`fuzz/seeds/`; `ohttp` has none;
`core/fuzz` regenerates its own with `cargo +nightly fuzz build seeds` and
`target/<triple>/release/seeds seeds`. The core's `fuzzing` feature, which
seals arbitrary bodies and handshake blocks, exists for these targets only.

## Run a mailbox

```
(cd mailbox && cargo run --bin zeconnect-mailbox -- 127.0.0.1:8787 --retention-secs 1209600)
```

`--retention-secs` defaults to 14 days (CONNECT §3). Add
`--seed-file <path>` to keep the gateway key across restarts (created,
mode 0600, when missing); the `keys_hash` line printed at start is what
an app puts in its offers (§3.1). `--store-file <path>` keeps frames in
a file instead of memory; alone, it is emptied at each start, and with
`--store-key-file <path>` (a 32-byte key, created, mode 0600, when missing)
frames held at a restart are held again until their retention ends. A
reader of both files learns the held ids, each one's PUT second and the
frames, still sealed by the session; freed slots are zeros. To change the
key, remove the key file: the next start makes a new one and empties the
store file, dropping held frames as at any loss (§3). For local development,
`(cd mailbox && cargo run --bin zeconnect-ohttp-relay -- 127.0.0.1:8788 http://127.0.0.1:8787/.well-known/ohttp-gateway)`
plays the relay; CONNECT §3 requires a deployment's relay to be run by
another party than the directory's. `mailbox/deploy/` has the service
files of a deployment.

## Build the library into an app

A Flutter wallet depends on [`dart/zeconnect_wallet`](../dart/zeconnect_wallet/README.md),
which brings the release library for Android (jniLibs for arm64-v8a,
armeabi-v7a, x86_64, x86) and iOS (`ZeconnectFfi.xcframework`) from this
repository's GitHub release, accepted only at the SHA-256 the package pins.
`ffi/tools/build-native.sh release` builds, packs and pins those archives;
`stage` builds them for `ZECONNECT_NATIVE_DIR`, without downloading.

An app that does not use the wallet package builds the library into its
own tree:

```
PROFILE=release APP_DIR=/path/to/flutter/app ffi/tools/build-native.sh all
```

writes the Dart binding, Android `jniLibs` and iOS static libraries into
that app, and `check`, with the same `PROFILE`, refuses artefacts built from
other sources. Without `PROFILE=release` it is a debug build that accepts
`http://` relays, for development only. The app brings its own mailbox client
(CONNECT §3.1); [Splitz's](https://github.com/Splitzapp/splitz/blob/main/app/lib/src/connect/mailbox.dart)
is one in Dart. The Dart
generator is uniffi-bindgen-dart 0.1.3. Prerequisites:
[the wallet package](../dart/zeconnect_wallet/README.md) §3.

iOS: link the static library into Runner. Dart finds its functions by name
at run time and nothing in Runner calls them, so a release link must keep
them. In `ios/Flutter/Debug.xcconfig` add

```
OTHER_LDFLAGS = $(inherited) -force_load $(PROJECT_DIR)/rust/$(PLATFORM_NAME)/libzeconnect_ffi.a
```

and in `ios/Flutter/Release.xcconfig`, and `ios/Flutter/Profile.xcconfig`
if the app has one:

```
OTHER_LDFLAGS = $(inherited) -force_load $(PROJECT_DIR)/rust/$(PLATFORM_NAME)/libzeconnect_ffi.a
DEAD_CODE_STRIPPING = NO
STRIP_STYLE = non-global
```

Without `DEAD_CODE_STRIPPING = NO` the release link drops every zeconnect
function, `-force_load` notwithstanding; without `STRIP_STYLE =
non-global` the archive `flutter build ipa` makes strips their names.
`nm -gU build/ios/archive/Runner.xcarchive/Products/Applications/Runner.app/Runner | grep -c uniffi_zeconnect_ffi`
must not print 0.

## Publish the native libraries

On a clean checkout of the commit to release, with the package's version
set in `pubspec.yaml`:

```sh
ffi/tools/build-native.sh release
```

builds the release library for every Android ABI and the iOS xcframework,
refuses a committed binding that is not the release library's, packs
`zeconnect-native-android-<version>.tar.gz` and
`zeconnect-native-ios-<version>.zip` into `ffi/target/native-release/dist`
with `SHA256SUMS` and `BUILD` (the source stamp and the toolchain), and
pins them: `SHA256SUMS` and `BUILD` into `dart/zeconnect_wallet/native/`,
the version and the iOS archive's hash into
`ios/zeconnect_wallet/Package.swift`. The archives are deterministic: equal
sources and an equal toolchain (`BUILD`) give equal bytes wherever the
checkout is, since the build runs in a copy at
`/tmp/zeconnect-native-release`; anyone with that toolchain can rebuild a
release and compare, which `build-native.sh release-check` (the
`native-release` lane) does. Commit the pins, tag that commit, push
both, and publish the archives on the tag:

```sh
v=$(sed -n 's/^version: *//p' dart/zeconnect_wallet/pubspec.yaml)
git add dart/zeconnect_wallet/native dart/zeconnect_wallet/ios/zeconnect_wallet/Package.swift
git commit -m "[wallet] Native libraries $v"
git tag "zeconnect_wallet-v$v"
git push origin main "zeconnect_wallet-v$v"
gh release create "zeconnect_wallet-v$v" --verify-tag --title "zeconnect_wallet $v" \
  --notes-file ffi/target/native-release/dist/BUILD \
  ffi/target/native-release/dist/zeconnect-native-android-$v.tar.gz \
  ffi/target/native-release/dist/zeconnect-native-ios-$v.zip \
  ffi/target/native-release/dist/SHA256SUMS
```

A wallet then depends on `ref: zeconnect_wallet-v<version>`. A release's
assets are never replaced: other bytes need a new version.

## Test the wallet package

In `dart/zeconnect_wallet`:

```sh
(cd ../../ffi && cargo build --features dev-relay)
(cd ../../mailbox && cargo build)
../../ffi/tools/build-native.sh package
flutter test     # real mailbox on 127.0.0.1:18791..18802 (ZECONNECT_*_TEST_PORT defines), real core
flutter analyze
```

The Android and iOS code builds into [`example/`](../dart/zeconnect_wallet/example), here with the
libraries `ffi/tools/build-native.sh stage` builds from this checkout:

```sh
export ZECONNECT_NATIVE_DIR=$PWD/../../ffi/target/native-release/stage
(cd example && flutter build apk --debug)
(cd example/android && ./gradlew :zeconnect_wallet:testDebugUnitTest)
(cd example && flutter build ios --simulator --no-codesign)
```
