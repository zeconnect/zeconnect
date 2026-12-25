![zeconnect](.github/assets/banner.png)

# zeconnect

An encrypted session between any app and a Zcash wallet, with post-quantum
key agreement (X25519 + ML-KEM-768): a bill splitter, a shop, a block
explorer or a website. The app asks; the wallet shows its own approval
screen and answers. For a payment the wallet builds, signs and broadcasts;
with the access modules an app can also be given an address, a sign-in, a
view of history, or pair as view only. The app
never holds spending keys or a viewing key.

- Key agreement: X-Wing (X25519 + ML-KEM-768); handshake follows the PQNoise
  pattern `pqNK`, with the psk mixed in at initialisation, bootstrapped by a QR or link offer (`zeconnect1:`).
- Transport: a mailbox directory storing fixed-size 4096-byte frames under
  ids that are never reused. A GET leaves the frame in place; the reader
  sends DELETE once it has saved the frame, so a lost answer or a crash
  loses nothing. A frame never deleted is dropped after the retention
  period (default 14 days). Clients reach it only through its Oblivious
  HTTP gateway (RFC 9458, X-Wing HPKE), by way of a relay that CONNECT §3
  requires another party to run; every mailbox operation and its answer has
  one size.
- Payload: ZIP 321 payment requests, Orchard recipients only, one or more
  payees in one transaction, each with an optional label; the wallet answers
  broadcast, declined, not built, or built and not sent (which may still
  land).
- Queries, to a wallet that declares `queries`: what became of a request,
  and where transactions stand in the wallet's history (mined, waiting,
  expired, absent, unread) with what each brought to its account, up to 90
  transactions per query.

Specification: [docs/CONNECT.md](docs/CONNECT.md); the optional swap
extension: [docs/SWAP.md](docs/SWAP.md); optional access modules for
addresses, sign-in, history and view-only pairing:
[docs/ACCESS.md](docs/ACCESS.md).

## Layout

| Path | What |
|---|---|
| `docs/CONNECT.md` | protocol specification, v1 draft |
| `docs/SWAP.md` | swap payment extension (types 0x16, 0x17), draft |
| `docs/ACCESS.md` | access modules (types 0x40..=0x47), draft |
| `tools/zip-drafts.py` | writes `docs/CONNECT.md` and `docs/SWAP.md` into a zcash/zips checkout as draft ZIPs (`write ZIPS`), or checks the drafts there are current (`check ZIPS`) |
| `model/` | ProVerif model of pairing, handshake with its confirmation code and hellos, request/result, a status query/answer, rekey from either side with the tie rule, and revocation; what relay and directory operators link by pooling records; and, as a design study that is not in the protocol, a rekey that moves the mailbox (`model/run.sh`) |
| `core/` | Rust implementation (crate `zeconnect`) |
| `ffi/` | task-level uniffi binding (crate `zeconnect_ffi`) and `tools/build-native.sh` |
| `mailbox/` | mailbox directory server (crate `zeconnect_mailbox`, binary `zeconnect-mailbox`) |
| `diff/` | second implementation in Python, written from the specification, and the differential lane |
| `core/fuzz/`, `mailbox/fuzz/` | cargo-fuzz targets for every parser reachable from untrusted bytes, with seed inputs |
| `deny.toml` | cargo-deny policy: advisories, licences, duplicate and banned crates, sources |

## Testing

Every push runs `ci.sh` on GitHub:

- published vectors: NIST ACVP ML-KEM-768 (FIPS 203), the X-Wing draft
  vectors, and Wycheproof for X25519, the AEAD and HKDF
- a second implementation in Python (`diff/`), checked against the Rust core
  on generated inputs and on the published vectors
- the ProVerif model of pairing, the handshake, the session and rekey
- constant time checked on the compiled aarch64 binary under Valgrind (the NEON backend; x86_64 AVX2 and portable backends are not checked)
- fuzzing of every parser reachable from untrusted bytes (18 targets)
- `cargo deny`, `cargo audit` and `cargo vet`

Mutation testing runs weekly. End to end, a development wallet and an app,
each built on this repository, have paired over zeconnect and paid
requests on regtest and, with small amounts, on mainnet.

## Lanes

```
(cd core && cargo test)
(cd ffi && cargo test)
(cd mailbox && cargo test)
for d in core ffi mailbox tls-front; do (cd $d && cargo clippy --all-targets -- -D warnings); done
diff/run.sh 64        # Rust and Python agree on generated and published vectors
model/run.sh          # needs proverif on PATH
for d in core ffi mailbox; do (cd $d && cargo deny --config ../deny.toml check && cargo audit); done
(cd core/fuzz && mkdir -p corpus/<t> && cargo +nightly fuzz run -O <t> corpus/<t> seeds/<t> -- -max_total_time=300)
(cd mailbox/fuzz && mkdir -p corpus/<t> && cargo +nightly fuzz run -O <t> corpus/<t> seeds/<t> -- -max_total_time=300)
```

Fuzz targets: `offer`, `handshake_msg0`, `handshake_msg1`, `handshake_msg2`,
`session_receive`, `session_from_bytes`, `payment_request`, `payment_result`,
`request_status`, `tx_status`, `hello`, `ohttp`, `swap`, `access`, `ffi_entry` (core), and
`mailbox_path`, `mailbox_store`, `mailbox_store_file` (mailbox). Seeds are in each `fuzz/seeds/`;
`core/fuzz` regenerates its own with `cargo +nightly fuzz build seeds` and
`target/<triple>/release/seeds seeds`. The core's `fuzzing` feature, which
seals arbitrary bodies and handshake blocks, exists for these targets only.

## Mailbox directory

```
(cd mailbox && cargo run --bin zeconnect-mailbox -- 127.0.0.1:8787 --retention-secs 1209600)
```

`--retention-secs` defaults to 14 days (docs/CONNECT.md §3). Add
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
`zeconnect-ohttp-relay 127.0.0.1:8788 http://127.0.0.1:8787/.well-known/ohttp-gateway`
plays the relay; CONNECT §3 requires a deployment's relay to be run by
another party than the directory's.

## Building for a Flutter app

A Flutter wallet depends on [`dart/zeconnect_wallet`](dart/zeconnect_wallet/README.md),
which brings the release library for Android (jniLibs for arm64-v8a,
armeabi-v7a, x86_64, x86) and iOS (`ZeconnectFfi.xcframework`) from this
repository's GitHub release, accepted only at the SHA-256 the package pins.
`ffi/tools/build-native.sh release` builds, packs and pins those archives;
`stage` builds them for `ZECONNECT_NATIVE_DIR`, without downloading.

An app that does not use the wallet package builds the library into its
own tree:

```
APP_DIR=/path/to/flutter/app ffi/tools/build-native.sh all
```

writes the Dart binding, Android `jniLibs` and iOS static libraries into
that app, and `check` refuses artefacts built from other sources. The Dart
generator is uniffi-bindgen-dart 0.1.3. Prerequisites:
[dart/zeconnect_wallet/README.md](dart/zeconnect_wallet/README.md) §3.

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

## AI use

Most of the code and documentation here was written with AI tools (Claude
Code). The maintainer directs the work and is responsible for all of it. It
has not had an external audit.

## License

MIT or Apache-2.0, at your option.
