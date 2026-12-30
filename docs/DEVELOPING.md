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

`model/move.pv` is a design study that is not in the protocol.

## Test

`./ci.sh` runs every lane; `CI_LANES='<pattern>' ./ci.sh` runs those whose names match:

- published vectors: NIST ACVP ML-KEM-768 (FIPS 203), the X-Wing draft, and Wycheproof
  for X25519, the AEAD and HKDF
- the Python implementation against the Rust core, on generated and published inputs
- the ProVerif models: pairing, handshake, requests, status queries, rekey, revocation,
  and what relay and directory operators can link by pooling their records
- constant time on the aarch64 binary (NEON only, not x86_64 AVX2 or portable)
- fuzzing of every parser that untrusted bytes can reach
- `cargo deny`, `cargo audit` and `cargo vet`

Mutation tests run weekly on GitHub.

### Fuzz targets

The targets are in each `fuzz/fuzz_targets/`, their seeds in `fuzz/seeds/` (`ohttp` has
none). To regenerate the core's seeds, run in `core/fuzz`:
`cargo +nightly fuzz build seeds`, then `target/<triple>/release/seeds seeds`.

The core's `fuzzing` feature is for these targets only.

## Run a mailbox

```
(cd mailbox && cargo run --bin zeconnect-mailbox -- 127.0.0.1:8787 --retention-secs 1209600)
```

It prints a `keys_hash`, which an app puts in its offers (CONNECT §3.1).

| Option | Effect |
|---|---|
| `--retention-secs <n>` | how long a frame is kept; 14 days (the default) or more (§3) |
| `--seed-file <path>` | keeps the gateway key across restarts |
| `--store-file <path>` | keeps frames in a file, not in memory; the file is emptied at each start |
| `--store-key-file <path>` | with `--store-file`: keeps the frames across restarts, until their retention ends. The file holds a 32-byte key |

- The mailbox creates a missing seed file or key file, with mode 0600.
- Someone with both the store file and its key file learns the held ids, when each frame
  was stored, and the frames, still encrypted by the session.
- To change the store key, delete the key file. The next start empties the store, so held
  frames are lost.

A relay for local development:

```
(cd mailbox && cargo run --bin zeconnect-ohttp-relay -- 127.0.0.1:8788 http://127.0.0.1:8787/.well-known/ohttp-gateway)
```

In a deployment, the relay and the mailbox must be run by different parties (§3).
`mailbox/deploy/` has the service files.

## Build the library into an app

**A Flutter wallet** uses [`dart/zeconnect_wallet`](../dart/zeconnect_wallet/README.md).
It downloads the release library from GitHub and accepts it only at the SHA-256 it pins.
To build the same library instead, run `ffi/tools/build-native.sh stage` and set
`ZECONNECT_NATIVE_DIR`.

**Any other app** builds the library into its own tree
([prerequisites](../dart/zeconnect_wallet/REFERENCE.md#build-the-library-from-source)):

```
PROFILE=release APP_DIR=/path/to/flutter/app ffi/tools/build-native.sh all
```

This writes the Dart binding, the Android `jniLibs` and the iOS static libraries into the
app. The Dart generator is uniffi-bindgen-dart 0.1.3.

- `check` in place of `all`, with the same `PROFILE`, refuses files built from other
  sources.
- Without `PROFILE=release` you get a debug build that accepts `http://` relays, for
  development only.
- The app brings its own mailbox client (CONNECT §3.1).
  [Splitz's](https://github.com/Splitzapp/splitz/blob/main/app/lib/src/connect/mailbox.dart)
  is one in Dart.

### iOS

Add to `Debug.xcconfig`, `Release.xcconfig` and, if the app has one, `Profile.xcconfig`
in `ios/Flutter`:

```
OTHER_LDFLAGS = $(inherited) -force_load $(PROJECT_DIR)/rust/$(PLATFORM_NAME)/libzeconnect_ffi.a
```

Dart finds the functions by name at run time. To keep them in a release build, also add to
`Release.xcconfig` and `Profile.xcconfig`:

```
DEAD_CODE_STRIPPING = NO
STRIP_STYLE = non-global
```

Check the archive. This must not print 0:

```
nm -gU build/ios/archive/Runner.xcarchive/Products/Applications/Runner.app/Runner | grep -c uniffi_zeconnect_ffi
```

## Publish the native libraries

Set the version in `pubspec.yaml`. Then, on a clean checkout of the commit to release:

```sh
ffi/tools/build-native.sh release
```

This builds the library for every Android ABI, iOS, macOS, Linux and Windows, refuses a committed Dart binding
that is not the library's, packs the archives into `ffi/target/native-release/dist`, and
pins their hashes in the package.

The same sources and toolchain (`BUILD`) give the same bytes. To rebuild a release and
compare, run `build-native.sh release-check`.

Then commit the pins, tag, push and publish:

```sh
v=$(sed -n 's/^version: *//p' dart/zeconnect_wallet/pubspec.yaml)
git add dart/zeconnect_wallet/native dart/zeconnect_wallet/{ios,macos}/zeconnect_wallet/Package.swift
git commit -m "[wallet] Native libraries $v"
git tag "zeconnect_wallet-v$v"
git push origin main "zeconnect_wallet-v$v"
gh release create "zeconnect_wallet-v$v" --verify-tag --title "zeconnect_wallet $v" \
  --notes-file ffi/target/native-release/dist/BUILD \
  ffi/target/native-release/dist/zeconnect-native-android-$v.tar.gz \
  ffi/target/native-release/dist/zeconnect-native-{ios,macos,windows}-$v.zip \
  ffi/target/native-release/dist/zeconnect-native-linux-$v.tar.gz \
  ffi/target/native-release/dist/SHA256SUMS
```

Publishing the release starts `.github/workflows/released.yml`: it builds the example on
macOS, Linux and Windows with the published library and runs it.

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

A desktop app is built and run by `example/tool/desktop_check.sh <macos|linux|windows>`,
on that system: it pairs a wallet with an app and answers a request over the mailbox in
`CHECK_RELAY` and `CHECK_OHTTP_RELAY`.

The package's Android and iOS code builds in
[`example/`](../dart/zeconnect_wallet/example):

```sh
../../ffi/tools/build-native.sh stage
export ZECONNECT_NATIVE_DIR=$PWD/../../ffi/target/native-release/stage
(cd example && flutter build apk --debug)
(cd example/android && ./gradlew :zeconnect_wallet:testDebugUnitTest)
(cd example && flutter build ios --simulator --no-codesign)
```
