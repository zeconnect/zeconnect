# Developing zeconnect

## Layout

| Path | What |
|---|---|
| `docs/` | the specifications: `CONNECT.md`, `SWAP.md`, `ACCESS.md` |
| `core/` | the protocol in Rust (crate `zeconnect`) |
| `ffi/` | the uniffi binding (crate `zeconnect_ffi`) and `tools/build-native.sh` |
| `dart/zeconnect_wallet/` | the wallet side for Flutter |
| `web/` | the app side for web pages (WebAssembly) |
| `mailbox/` | the mailbox server (crate `zeconnect_mailbox`, binary `zeconnect-mailbox`) |
| `tls-front/` | the TLS terminator in front of the mailbox and the relay |
| `diff/` | a second implementation in Python, written from the specification, and the differential lane |
| `model/` | the ProVerif models; run them with `model/run.sh` |
| `ct/` | the constant-time check of the built binary |
| `core/fuzz/`, `mailbox/fuzz/` | the fuzz targets and their seed inputs |
| `deny.toml` | the cargo-deny policy: advisories, licences, duplicate and banned crates, sources |

The models cover pairing, the handshake, requests, status queries, rekey from either
side, revocation, and what relay and directory operators can link by pooling their
records. `move.pv` is a design study that is not in the protocol.

## Test

`./ci.sh` runs every lane. `CI_LANES='<pattern>' ./ci.sh` runs the lanes whose names
match. The lanes cover:

- published vectors: NIST ACVP ML-KEM-768 (FIPS 203), the X-Wing draft, and Wycheproof
  for X25519, the AEAD and HKDF
- the Python implementation (`diff/`) against the Rust core, on generated inputs and on
  the published vectors
- the ProVerif models
- constant time on the compiled aarch64 binary under Valgrind. This checks the NEON
  backend only, not the x86_64 AVX2 and portable backends.
- fuzzing of every parser that untrusted bytes can reach
- `cargo deny`, `cargo audit` and `cargo vet`

Mutation tests run weekly on GitHub.

A development wallet and an app, each built on this repository, have paired and paid
requests on regtest, testnet and, with small amounts, mainnet.

### Fuzz targets

- Core: `offer`, `handshake_msg0`, `handshake_msg1`, `handshake_msg2`,
  `session_receive`, `session_from_bytes`, `payment_request`, `payment_result`,
  `request_status`, `tx_status`, `hello`, `ohttp`, `swap`, `access`, `ffi_entry`
- Mailbox: `mailbox_path`, `mailbox_store`, `mailbox_store_file`

Seeds are in each `fuzz/seeds/`; `ohttp` has none. To regenerate the core's seeds, run
in `core/fuzz`: `cargo +nightly fuzz build seeds`, then
`target/<triple>/release/seeds seeds`.

The core's `fuzzing` feature seals arbitrary bodies and handshake blocks. It is for
these targets only.

## Run a mailbox

```
(cd mailbox && cargo run --bin zeconnect-mailbox -- 127.0.0.1:8787 --retention-secs 1209600)
```

At start the mailbox prints a `keys_hash` line. An app puts that hash in its offers
(CONNECT §3.1).

| Option | Effect |
|---|---|
| `--retention-secs <n>` | how long a frame is kept; 14 days (the default) or more (§3) |
| `--seed-file <path>` | keeps the gateway key across restarts |
| `--store-file <path>` | keeps frames in a file, not in memory; the file is emptied at each start |
| `--store-key-file <path>` | with `--store-file`: keeps the frames across restarts, until their retention ends. The file holds a 32-byte key |

- The mailbox creates a missing seed file or key file, with mode 0600.
- Someone who reads both the store file and its key file learns the held ids, the second
  each frame was stored, and the frames, still encrypted by the session. Freed slots are
  zeros.
- To change the store key, delete the key file. The next start makes a new key and
  empties the store, so held frames are lost (§3).

For local development, run the relay with:

```
(cd mailbox && cargo run --bin zeconnect-ohttp-relay -- 127.0.0.1:8788 http://127.0.0.1:8787/.well-known/ohttp-gateway)
```

In a deployment, the relay and the mailbox must be run by different parties (§3).
`mailbox/deploy/` has the service files.

## Build the library into an app

**A Flutter wallet** uses [`dart/zeconnect_wallet`](../dart/zeconnect_wallet/README.md).
The package downloads the release library from this repository's GitHub release, and
accepts it only at the SHA-256 the package pins:

- Android: jniLibs for arm64-v8a, armeabi-v7a, x86_64 and x86
- iOS: `ZeconnectFfi.xcframework`

`ffi/tools/build-native.sh stage` builds the same libraries for `ZECONNECT_NATIVE_DIR`,
without a download.

**Any other app** builds the library into its own tree. For the prerequisites, see
[building the library](../dart/zeconnect_wallet/REFERENCE.md#build-the-library-from-source).

```
PROFILE=release APP_DIR=/path/to/flutter/app ffi/tools/build-native.sh all
```

This writes the Dart binding, the Android `jniLibs` and the iOS static libraries into the
app. The Dart generator is uniffi-bindgen-dart 0.1.3.

- Run `check` in place of `all`, with the same `PROFILE`, to refuse files built from
  other sources.
- Without `PROFILE=release` you get a debug build that accepts `http://` relays. Use it
  for development only.
- The app brings its own mailbox client (CONNECT §3.1).
  [Splitz's](https://github.com/Splitzapp/splitz/blob/main/app/lib/src/connect/mailbox.dart)
  is one in Dart.

### iOS

Link the static library into Runner. In `ios/Flutter/Debug.xcconfig` add:

```
OTHER_LDFLAGS = $(inherited) -force_load $(PROJECT_DIR)/rust/$(PLATFORM_NAME)/libzeconnect_ffi.a
```

In `ios/Flutter/Release.xcconfig`, and in `ios/Flutter/Profile.xcconfig` if the app has
one, add:

```
OTHER_LDFLAGS = $(inherited) -force_load $(PROJECT_DIR)/rust/$(PLATFORM_NAME)/libzeconnect_ffi.a
DEAD_CODE_STRIPPING = NO
STRIP_STYLE = non-global
```

Dart finds the functions by name at run time, so the release build must keep them:

- Without `DEAD_CODE_STRIPPING = NO`, the release link drops every zeconnect function,
  even with `-force_load`.
- Without `STRIP_STYLE = non-global`, the archive that `flutter build ipa` makes loses
  their names.

Check the archive. This must not print 0:

```
nm -gU build/ios/archive/Runner.xcarchive/Products/Applications/Runner.app/Runner | grep -c uniffi_zeconnect_ffi
```

## Publish the native libraries

Set the package's version in `pubspec.yaml`. Then, on a clean checkout of the commit to
release:

```sh
ffi/tools/build-native.sh release
```

This command:

1. builds the release library for every Android ABI and the iOS xcframework
2. refuses a committed Dart binding that is not the release library's
3. packs `zeconnect-native-android-<version>.tar.gz`,
   `zeconnect-native-ios-<version>.zip`, `SHA256SUMS` and `BUILD` (the source stamp and
   the toolchain) into `ffi/target/native-release/dist`
4. pins them: `SHA256SUMS` and `BUILD` in `dart/zeconnect_wallet/native/`, and the
   version and the iOS archive's hash in `ios/zeconnect_wallet/Package.swift`

Anyone can rebuild a release and compare. The same sources and the same toolchain
(`BUILD`) give the same bytes, because the build runs in a copy at
`/tmp/zeconnect-native-release`. `build-native.sh release-check` (the `native-release`
lane) does this.

Then commit the pins, tag that commit, push both, and publish the archives on the tag:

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

A wallet then depends on `ref: zeconnect_wallet-v<version>`. Never replace a release's
files: other bytes need a new version.

## Test the wallet package

In `dart/zeconnect_wallet`:

```sh
(cd ../../ffi && cargo build --features dev-relay)
(cd ../../mailbox && cargo build)
../../ffi/tools/build-native.sh package
flutter test     # real mailbox on 127.0.0.1:18791..18802 (ZECONNECT_*_TEST_PORT defines), real core
flutter analyze
```

The package's Android and iOS code builds in
[`example/`](../dart/zeconnect_wallet/example). First run
`../../ffi/tools/build-native.sh stage` to build the libraries from this checkout. Then:

```sh
export ZECONNECT_NATIVE_DIR=$PWD/../../ffi/target/native-release/stage
(cd example && flutter build apk --debug)
(cd example/android && ./gradlew :zeconnect_wallet:testDebugUnitTest)
(cd example && flutter build ios --simulator --no-codesign)
```
