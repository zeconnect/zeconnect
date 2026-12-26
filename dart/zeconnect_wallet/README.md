# zeconnect_wallet

The wallet side of zeconnect ([docs/CONNECT.md](../../docs/CONNECT.md)) for
a Flutter wallet. It pairs with an app from a `zeconnect1:` offer, receives
the app's payment requests, sends the wallet's answers, and answers the
app's status queries from the wallet's own state, all through the same Rust
core every other zeconnect implementation links.

The package never builds, proves, signs or broadcasts a transaction. Your
wallet shows its own approval screen, pays with its own send logic, and
reports the outcome.

## Quick start

[`ZeconnectSession`](lib/src/session.dart) runs one pairing for a wallet:
opening and polling, pausing while the wallet is locked, the §2.2 wake,
which request to show next, and a record of every answer so that a status
query or a restart reads what was decided. The screens in
[`lib/src/ui`](lib/src/ui) run over it: Connect an app
(`ZeconnectConnectScreen`), Review payment and Review swap payment, opened
by themselves by `ZeconnectRequestSurfacer`, which also opens Connect an
app when another app on the phone hands over its offer. The wallet
supplies its hello, its secure storage, its history, and through
`ZeconnectWalletUi` its account, its proposal and its send. This is the
whole integration, same-device handoff included, and no Kotlin or Swift
([`example/lib/wallet_session.dart`](example/lib/wallet_session.dart)):

```dart
import 'package:flutter/material.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has: secure storage, its history, its send.
abstract class MyWallet implements SecretStrings, WalletLedger {
  String get networkName; // 'main' or 'test'
  String? get accountId;

  /// One unsigned transaction paying the ZIP 321 request as the wallet's own
  /// reader reads it; throws CannotPay when the wallet cannot build it.
  Future<MyProposal> propose(String account, String zip321Uri);
  Future<SendResult> send(MyProposal p);
  Future<void> discard(MyProposal p);
}

abstract class MyProposal {
  int get feeZat;
  int get totalZat;

  /// Each payment output, (address, zatoshi), as the wallet read the URI.
  List<(String, BigInt)> get outputs;

  /// The memo text sent with each of [outputs], in that order; null for none.
  List<String?> get memos;
}

/// The screens' hooks into the wallet.
class MyWalletUi extends ZeconnectWalletUi {
  const MyWalletUi(this.wallet);
  final MyWallet wallet;

  @override
  String? get accountId => wallet.accountId;

  @override
  Future<PreparedPayment> preparePayment(IncomingRequest request, String account) async {
    final p = await wallet.propose(account, request.uri);
    // §6.2 rules 9 and 13: the wallet's reading must be the payments, and the
    // memos, that the core checked and the review shows.
    final mismatch = outputsMismatch(request.payments, p.outputs, memos: p.memos);
    if (mismatch != null) {
      await wallet.discard(p);
      throw CannotPay(mismatch);
    }
    return PreparedPayment(
      feeZat: p.feeZat,
      totalZat: p.totalZat,
      send: () => wallet.send(p),
      release: () => wallet.discard(p),
    );
  }
}

ZeconnectSession startZeconnect(MyWallet wallet) {
  tryLoadZeconnectLibrary(log: debugPrint);
  final session = ZeconnectSession(
    hello: () => switch (networkNamed(wallet.networkName)) {
      null => null,
      final network => WalletHello(
          walletName: 'My Wallet',
          network: network,
          multiRecipient: true,
          nu63: true,
          queries: true,
          maxPayments: 0,
          swaps: false,
          handoffReturn: true,
          lifecycle: true,
        ),
    },
    secrets: wallet,
    ledger: wallet,
  );
  session.ensureOpen();
  return session;
}

/// iOS: your Universal Link prefix, as you publish it to apps, and each
/// Universal Link your app receives. False when it is not a handoff link:
/// route it as before. Android needs nothing.
const myLinkPrefix = 'https://wallet.example/zeconnect/pair';
bool onLink(String link) => ZeconnectHandoff.instance.receiveLink(link, linkPrefix: myLinkPrefix);

/// The wallet's app: each request the paired app sends opens its review,
/// and each offer an app on this phone hands over opens Connect an app.
class MyApp extends StatelessWidget {
  MyApp({super.key, required this.session, required this.wallet});
  final ZeconnectSession session;
  final MyWallet wallet;
  final _navigator = GlobalKey<NavigatorState>();

  @override
  Widget build(BuildContext context) => MaterialApp(
        navigatorKey: _navigator,
        builder: (context, child) => ZeconnectRequestSurfacer(
          session: session,
          ui: MyWalletUi(wallet),
          navigatorKey: _navigator,
          child: child!,
        ),
        home: Builder(
          builder: (context) => TextButton(
            // Settings → Connect an app.
            onPressed: () => ZeconnectRequestSurfacer.openConnect(context),
            child: const Text('Connect an app'),
          ),
        ),
      );
}
```

Keep what `SecretStrings` stores out of backups and device transfers:
section 4 gives the Keychain options and the Android manifest entries, and
why.

Call `session.pause()` when the wallet locks and `session.openForRequests()`
when it unlocks, and return false from the surfacer's `canSurface` while
locked. An offer another app hands over while the session is paused or
`canSurface` is false starts no pairing, also with Connect an app open: it
waits, and pairs within a second of the wallet being usable again, or is
refused as expired if its end passed meanwhile. Open
Connect an app from your own screens with
`ZeconnectRequestSurfacer.openConnect(context)`. A wake from the app
(§2.2), or the wallet coming to the front, reads the mailbox: the pairing
in progress, or the paired app's requests. Any app can send a wake: however
many arrive, one read waits, and an approval, an answer or a disconnect goes
before it. `openForRequests()` also sends what waited while the wallet was
offline, such as a disconnect.

The screens draw only from the app's `Theme` (Material widgets, the
`ColorScheme` and `TextTheme`) and bring no fonts, colours or assets.
Every string they show, and every reason they send the app, is a member of
`ZeconnectStrings`: subclass it and return it from
`ZeconnectWalletUi.strings` to translate them. `ZeconnectKeys` names the
widgets for the wallet's own widget and device tests.

What a wallet that adopts this must do, beyond the hooks below:

- **Hello.** Set `queries` and `lifecycle`. The app then gives each request an
  end time, can take one back, and hears that the pairing was confirmed and
  that a request still waits (CONNECT §6.7).
- **Ledger.** Answer `WalletLedger` from your own scanned state, never from a
  server; every txid is lower-case hex in explorer byte order:

  | Method | Answers |
  |---|---|
  | `Future<Map<String, HistoryTx>> history(String account)` | every transaction by txid: `HistoryTx(minedHeight:, expired:, balanceDelta:)`; throws when it cannot be read |
  | `bool fullyScanned(String account)` | scanned to the chain tip |
  | `Future<int> scannedTo(String account)` | the height up to which no block is missing |
  | `Future<int> expiryHeight(String account)` | the expiry height of a transaction built now |
  | `Future<List<MinedPayment>> paying(String account, List<(String, int)> outputs)` | the mined transactions, `(txid:, height:)`, that pay every one of these addresses and zatoshi, matched by receiver |

  The last three settle a request whose signing was cut off (§6.3, "Doubt
  ends"). Nothing is signed when `expiryHeight` throws or is not above
  `scannedTo`. Never build a transaction without an expiry height for a
  request.

  `paying` gets the addresses the request named. Do not compare them as text:
  a transaction pays one receiver of a Unified Address, and after a rescan
  your history may hold that receiver alone. Compare the Orchard receiver of
  the address, or a swap's transparent deposit address, with the receiver each
  output paid. An empty list tells the app that the request was not paid.
- **Send.** Build nothing and sign nothing outside the `send` you return: it
  runs only after the request passed the one gate that stops an expired,
  withdrawn, answered or ended request.
- **Memos.** Send each payee the `memo` in `request.payments`, which the review
  shows whole, and no other. When you build from `request.uri` with your own
  ZIP 321 reader, pass the memo texts it read to `outputsMismatch(memos: ...)`,
  as the quick start does.
- **Relay.** Without a relay of its own, the wallet's IP address goes to the
  relay the app named in its offer, and so to whoever runs it: the app's
  operator can. They learn the address and when the wallet is in use, for as
  long as the pairing lasts. Pass `ohttpRelay: 'https://...'` to
  `ZeconnectSession`, a relay you chose; every mailbox operation then goes to
  it and none to the app's. Section 7 says what it must do.
- **Overlays (Android).** Another app allowed to draw over others can cover
  what an approval screen says and leave its button to be tapped. The package
  does not change your window: protect it in your activity, below.
- **Swaps.** Give `SwapDeposit.quoted`, the amount the quote delivers, when you
  know it. The review shows it beside the amount the app says is owed.
- **Erasing.** Before the wallet or the pairing's account is erased, await
  `session.disconnect()`: the app hears the outcome of each open request.
  `Refused` means the pairing is still there. `Deferred` means the end is
  stored and still to be sent: keep the store, and call `openForRequests()`,
  until `session.connector!.outboxLength` is 0.

Against overlays, in the activity that holds the approval screens, with
`<uses-permission android:name="android.permission.HIDE_OVERLAY_WINDOWS" />`
in your manifest:

```kotlin
import android.os.Build
import android.os.Bundle
import io.flutter.embedding.android.FlutterActivity

class MainActivity : FlutterActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Android 12 and later: no other app's overlay is drawn over this window.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        // Every version: a tap where another app's window covers this one is dropped.
        window.decorView.filterTouchesWhenObscured = true
    }
}
```

What the session keeps in `SecretStrings` while a pairing lasts: the pairing,
its account, and a record of each request it answered. The record of a request
that may stand for a built or sent transaction stays until the pairing ends. Of
the requests that ended with nothing signed, the latest 2048 records stay; asked
about an older one, the wallet answers that it holds no record of it, which
tells the app that it is never paid (CONNECT §6.4). When the pairing ends, by
either side, the account and every record are deleted. What stays then, until
it is done, is each frame still to be sent, such as the disconnect, and the id
of each mailbox frame still to be deleted.

What the hooks of `ZeconnectWalletUi` do:

| Hook | Required | What it does |
|---|---|---|
| `accountId` | yes | The account a new pairing pays from; null while none is open. |
| `preparePayment` | yes | Proposes, unsigned, one transaction paying exactly the request (§6.2 rule 9); returns its fee, its total, `send` and `release`. Throw `CannotPay(reason)` when the wallet cannot build exactly that transaction, for example when `outputsMismatch` finds that the wallet's own ZIP 321 reader reads other payments or memos. |
| `prepareSwap` | with `swaps` | Resolves the request's CAIP-19 `asset` against your provider's assets, exactly one or `CannotPay` (SWAP §2 rule 3), and takes a quote sending exactly `zat` (rule 5); returns the `SwapDeposit`, your own name for the asset (`assetName`, e.g. `USDC on Base`), the quoted receipt, fee, total, the quote's expiry, `send` and `release`. |
| `formatZat` | no | An amount for display; exact decimal ZEC by default. |
| `scanOffer` | no | The wallet's scanner; without it only the field to paste a code into is shown. |
| `strings` | no | The screens' text. |

What the screens decide, so the wallet does not:

- The proposal or quote is taken when a review opens, so the fee shown is
  the fee signed. Until it arrives the review shows the request and that the
  wallet is working, with no Approve and no Decline; then both appear
  together. Back leaves the review at any time before an answer.
- A tap meant for something else approves nothing. Approve and Decline stand
  side by side, so nothing added above them moves one to where the other
  was, and each button that approves a request, an app or the codes takes
  taps only once it has been live for 0.8 s with the screen fully open and in
  front; it is shown disabled until then.
- Each payee is shown with its amount and address; a label is the app's
  claim and is shown above the address, never instead of it. Its whole memo
  and message are shown, and the app's name as the name it gave itself. The
  request code of §6.2.1 is shown on both reviews.
- Approving records the request as being signed before `send` runs
  (`payAndAnswer`, `paySwapAndAnswer`); Back is refused until the answer is
  sent. Leaving a review before answering releases the proposal and
  answers nothing: the request stays listed on Connect an app.
- Once signing began, only the record says what came of it. A payment whose
  record is gone after a restart is answered in doubt; a swap, whose answer
  needs the deposit only that record names, stays listed until the pairing
  ends. Neither can be declined: its review says it may have been sent.
- A swap quote at or past its expiry is never paid: the app hears notBuilt.
  The deadline (`PreparedSwap.expiresAt`, `paySwapAndAnswer`'s `expiresAt`) is
  read again after the last wait, right before `send` runs.
  A deposit whose fields a result cannot carry (SWAP §2) is refused before
  anything is signed. A swap approved while the request records cannot be
  read signs nothing and answers nothing (`paySwapAndAnswer` throws
  `RecordsUnreadable`); its review says so and the request stays listed.
- A request that expires, is withdrawn or ends with the pairing while its
  review is open sends nothing, and the review says which happened. The app
  hears notBuilt for the first two; one that ended the pairing hears nothing
  more.
- One review is open at a time; the next opens when it closes.

Sections 1–3 below add the package and load the native library; sections 4–10
describe the [`WalletConnector`](lib/src/connector.dart) the session is
built on, for a wallet that wants to drive it directly.

## Same-device handoff

An app on the same phone hands the wallet its offer instead of showing a
QR code, and the two take turns until the person approves the app on the
wallet, with no code to compare (CONNECT §2.1, §2.2). The package carries
the platform side, and the quick start above already uses it: the
surfacer holds a [`SessionHandoff`](lib/src/handoff_channel.dart) for the
session, and the wallet adds `handoffReturn: true` to its hello and, on
iOS, passes its Universal Links to `onLink`.

What `SessionHandoff` does, so the wallet does not:

- An offer opens Connect an app, which pairs at once; with one open, that
  screen takes it. A handoff refused before the core reads it is shown
  only while nothing is paired or pairing.
- The wake of message 1 goes to the app as soon as it is set; a wake from
  the app, or the wallet coming to the front, reads the next frame.
- The approval screen says what the wallet knows of the app. On Android the
  system names the launching package: "Opened from Label (package)", where the
  only brackets are the package's (`launcherName`). On iOS nothing says who
  sent the offer, which may come from a link in a message or on a web page:
  the return link's host is shown as the app's own claim ("This app says it is
  app.example. My Wallet cannot check that."). Both tell the person to approve
  only if they just tapped Connect in that app. Approving returns to the
  package, or opens the return link.
- A wake that reaches no app drops the pairing; a return that reaches no
  app removes the approved one. Both say so on Connect an app.

A wallet with its own screens uses `SessionHandoff` directly: its
`events` carry offers and refusals, `pair` and `confirm` pair and return,
and `returnTarget` names the app, on iOS only as the app's own claim. Pass
`usable`, false while the wallet is locked: an offer reaches `events` only
while it is true and the session is not paused.

Android: nothing to add. The package's manifest, merged into your app's,
declares an exported activity for `zeconnect.action.PAIR` and a `<queries>`
entry for `zeconnect.action.RETURN`. The activity hands only the
`zeconnect.extra.OFFER` String to Dart, with the launching package when
the app shared its identity (`Activity.getLaunchedFromPackage()`, Android
14 and later), and brings your app's task to the front; it holds one
intent in memory until `events` is first listened to, and two offers
that arrive before then are refused together (§2.2). Without a
launching package the pairing compares codes. Any installed app can start
an exported activity, so the extra is untrusted input: it is checked
with the offer-text rule of §2 before the core reads it, and again by the
core. To leave handoff out of a build, remove the
activity in your manifest:

```xml
<activity android:name="io.github.zeconnect.wallet.ZeconnectPairActivity" tools:node="remove" />
```

iOS: claim your link prefix. Add `applinks:<host>` to your Associated
Domains entitlement and serve
`https://<host>/.well-known/apple-app-site-association` (https, no
redirects) listing your app id with a component matching the path, for
example:

```json
{"applinks":{"details":[{"appIDs":["TEAMID.your.bundle.id"],
  "components":[{"/":"/zeconnect/pair","comment":"zeconnect handoff; the offer is in the fragment"}]}]}}
```

Pass every Universal Link your app receives, from whichever link package
it uses, to `receiveLink`: it takes exactly your prefix followed by `#`
and leaves every other link to you. The page at the path, reached when
your wallet is not installed, should say so and must run no script that
reads the fragment. Returns and wakes are opened with `universalLinksOnly`,
so iOS never hands them to a browser. iOS 15 or later.

## 1. Add the package

```yaml
dependencies:
  zeconnect_wallet:
    git:
      url: https://github.com/zeconnect/zeconnect.git
      path: dart/zeconnect_wallet
      ref: zeconnect_wallet-v0.2.1
```

Coming from v0.2.0:

- A frame whose mailbox id other bytes hold is dropped and reported in
  `lastError`; the frames after it are sent. v0.2.0 stopped at it.
- A saved swap request the rules refuse has `refused` set in `swapRequests`
  and is never for the person to approve (section 7). A wallet that lists
  `swapRequests` itself leaves those out.
- Sessions v0.2.0 saved load, and v0.2.0 loads what this version saves.

Coming from v0.1.1:

- A payee, and a session address, is a Unified Address with an Orchard
  receiver; v0.1.1 also took a Sapling address. A request v0.1.1 saved with
  another payee is answered, not offered (section 7).
- The `canPay` access module is gone (`AccessModule.canPay` and its `canPay`
  handler).
- The gateway's key configuration is fetched through the relay, not from the
  directory, and no redirect is followed. `ohttpRelay` names a relay of your
  own, and `ZeconnectSession` takes your HTTP client.
- Sessions v0.1.1 saved load; v0.1.1 cannot load what this version saves.

The iOS app targets iOS 15 or later: set `IPHONEOS_DEPLOYMENT_TARGET` to
15.0 in the Xcode project and, with CocoaPods, `platform :ios, '15.0'` in
`ios/Podfile`. An Xcode that builds for iOS 15 and later only also refuses
a pod with a lower target; set the pods' target in the Podfile:

```ruby
post_install do |installer|
  installer.pods_project.targets.each do |target|
    flutter_additional_ios_build_settings(target)
    target.build_configurations.each do |config|
      config.build_settings['IPHONEOS_DEPLOYMENT_TARGET'] = '15.0'
    end
  end
end
```

That is the whole setup: no Rust, no NDK, no changes to the Gradle files.
Building the app fetches the zeconnect_ffi release
library for the package's version from the GitHub release
`zeconnect_wallet-v<version>`, and accepts it only when its SHA-256 is the
one [`native/SHA256SUMS`](native/SHA256SUMS) pins: other bytes fail the
build.

- Android: the plugin's Gradle task `zeconnectNativeLibs` fetches
  `zeconnect-native-android-<version>.tar.gz` and puts
  `libzeconnect_ffi.so` for arm64-v8a, armeabi-v7a, x86_64 and x86 on the
  plugin's jniLibs, which the app's APK or bundle merges. The archive is
  kept in `~/.gradle/caches/zeconnect-native/<sha256>/`.
- iOS, with CocoaPods or Swift Package Manager: `ZeconnectFfi.xcframework`
  from `zeconnect-native-ios-<version>.zip`, a dynamic framework for
  devices (arm64) and the simulator (arm64, x86_64). CocoaPods unpacks it
  at `pod install` ([`ios/zeconnect_native.rb`](ios/zeconnect_native.rb);
  the archive is kept in `~/Library/Caches/zeconnect-native/<sha256>/`);
  Swift Package Manager fetches it as a binary target whose checksum is
  the pinned hash. The app embeds the framework and loads it at launch.

The first build needs the network; later builds use the cache.
`ZECONNECT_NATIVE_BASE_URL` fetches the same pinned archives from another
location (the URL of the directory holding them; https for Swift Package
Manager).

The library is a release build (no dev-relay, no debug assertions), which
a release app requires (section 2).

An app that linked the library itself removes
`android/app/src/main/jniLibs/*/libzeconnect_ffi.so` (two copies fail the
Android merge), `ios/rust/`, and the `-force_load`, `DEAD_CODE_STRIPPING`
and `STRIP_STYLE` lines from its xcconfig files.

macOS, Windows, Linux: no library comes for a desktop app. A desktop app
bundles one itself and passes its path as `hostLibraryPath` (section 2);
without one, `loadZeconnectLibrary` throws `StateError`, so a wallet that
also ships on desktop calls it only on iOS and Android, or catches the
error and leaves the feature off.

## 2. Load the library once, at startup

```dart
import 'package:flutter/widgets.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

void main() {
  loadZeconnectLibrary();
  runApp(const WalletApp()); // the wallet's own root widget
}
```

On iOS this finds the framework's functions in the process; on Android it
opens `libzeconnect_ffi.so`. A device whose ABI has no library fails here
(catch it, or call `tryLoadZeconnectLibrary`, and leave the feature off).
In a build that is not a debug build, `loadZeconnectLibrary` throws
`StateError` when the library reports dev-relay or debug assertions
(`buildInfo()`). Under `flutter test` pass the host library:
`loadZeconnectLibrary(hostLibraryPath:
'$ZC/ffi/target/debug/libzeconnect_ffi.dylib')`, or
`--dart-define=ZECONNECT_LIBRARY=<that path>`.

## 3. Build the library from source (optional)

To build what the release carries from a zeconnect checkout at `$ZC`
instead of downloading it (macOS; prerequisites below):

```sh
$ZC/ffi/tools/build-native.sh stage
export ZECONNECT_NATIVE_DIR=$ZC/ffi/target/native-release/stage
flutter build apk        # or appbundle, ios, ipa
```

With `ZECONNECT_NATIVE_DIR` set (in the environment, or as a Gradle
property for Android) the plugin takes
`<dir>/jniLibs/<abi>/libzeconnect_ffi.so` and
`<dir>/ZeconnectFfi.xcframework` from that directory, with no download and
no hash. CocoaPods copies the framework at `pod install`: run it again
(`cd ios && pod install`) after changing the directory or its contents.
`stage` builds the release profile; `PROFILE=debug` builds the debug
profile with dev-relay, which only a debug app accepts, and
`ANDROID_ABIS="arm64-v8a x86_64"` builds fewer Android ABIs.

Prerequisites:

- Rust with these targets: `rustup target add aarch64-apple-ios
  aarch64-apple-ios-sim x86_64-apple-ios aarch64-linux-android
  armv7-linux-androideabi x86_64-linux-android i686-linux-android`.
- Android NDK 28.2.13676358, looked for at
  `~/Library/Android/sdk/ndk/28.2.13676358`; set `ANDROID_NDK_HOME` to use
  another. The script builds on macOS (it uses the NDK's `darwin-x86_64`
  toolchain).
- Xcode.
- uniffi-bindgen-dart 0.1.3 is installed by the script on first use, into
  `~/.local/share/zeconnect-tools` (`cargo install`, needs the network
  once); `UNIFFI_BINDGEN_DART` names another copy.

The Dart binding (`lib/src/ffi/zeconnect_ffi.dart`) is generated from the
Rust sources and committed; `$ZC/ffi/tools/build-native.sh package`
regenerates it and builds the host library for `flutter test`.

### Publishing the native libraries (maintainers)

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

## 4. Give it a store

The connector persists one blob holding every session secret, the request
queue and the frames in flight. Store it in Keychain / Keystore-backed
storage only, and replace it in one write:

```dart
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

class SecureWalletStore implements WalletStore {
  SecureWalletStore(this.key);
  final String key; // one key per paired app
  final _s = const FlutterSecureStorage(
    // iOS: a ThisDeviceOnly Keychain item, not synchronized to iCloud.
    iOptions: IOSOptions(
      accessibility: KeychainAccessibility.first_unlock_this_device,
      synchronizable: false,
    ),
    // Android: a failed read throws; the default erases the storage.
    aOptions: AndroidOptions(resetOnError: false),
  );

  @override
  Future<Uint8List?> read() async {
    final v = await _s.read(key: key);
    return v == null ? null : base64Decode(v);
  }

  @override
  Future<void> write(Uint8List bytes) => _s.write(key: key, value: base64Encode(bytes));

  @override
  Future<void> delete() => _s.delete(key: key);
}
```

(`flutter_secure_storage` is your wallet's dependency, not this package's;
any store with an atomic single-key write works. The options above are those
of 11.2.0.)

**Keep the session out of backups and device transfers.** Each frame the
wallet sends is encrypted under a key and nonce derived from the session's
message counter. A session brought back as it was earlier, by a restored
backup, a copied phone or a synced keychain, counts from the older value and
encrypts a different message under a ChaCha20-Poly1305 key and nonce already
used: whoever holds both frames, such as the mailbox directory, learns how
the two messages differ (CONNECT §3). A person who moves to another phone
pairs again. This holds for the blob here and for what `ZeconnectSession`
writes through your `SecretStrings`.

iOS: the two `iOptions` above. The plugin's default accessibility is
`unlocked`, whose items can move to a new device.

Android: the plugin keeps its items in shared preferences, which Auto Backup
and device transfer copy unless your manifest says otherwise. In
`android/app/src/main/AndroidManifest.xml`:

```xml
<application
    android:allowBackup="false"
    android:fullBackupContent="false"
    android:dataExtractionRules="@xml/data_extraction_rules">
```

In `android/app/src/main/res/xml/data_extraction_rules.xml`:

```xml
<?xml version="1.0" encoding="utf-8"?>
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="root" path="." />
        <exclude domain="file" path="." />
        <exclude domain="database" path="." />
        <exclude domain="sharedpref" path="." />
        <exclude domain="external" path="." />
    </cloud-backup>
    <device-transfer>
        <exclude domain="root" path="." />
        <exclude domain="file" path="." />
        <exclude domain="database" path="." />
        <exclude domain="sharedpref" path="." />
        <exclude domain="external" path="." />
    </device-transfer>
</data-extraction-rules>
```

`allowBackup="false"` alone is not enough: on Android 12 and later some
manufacturers' phones still copy the app's data to a new phone, and the
`device-transfer` rules are what excludes it. A wallet that backs up other
data leaves `allowBackup` on and excludes the `sharedpref` domain in both
sections, and in a `fullBackupContent` file for Android 11 and earlier.

## 5. Create and open a connector

One connector holds one pairing. For several paired apps, use one
connector per app, each with its own store key.

```dart
final connector = WalletConnector(
  wallet: const WalletHello(
    walletName: 'My Wallet',
    network: Network.main,
    multiRecipient: true, // you pay every payee of a request in one transaction
    nu63: true,           // you pay Orchard receivers into Ironwood (ZIP 326); every payee has one
    queries: true,        // you answer status queries (section 8)
    maxPayments: 0,       // most payees you sign in one transaction; 0 = no limit
    swaps: false,         // you run USDC swaps for the app (docs/SWAP.md)
    handoffReturn: false, // you return to the app by its link (section 2.2)
    lifecycle: true,      // you honour end times and withdrawals (section 7); needs queries
  ),
  store: SecureWalletStore('zeconnect.app1'),
  requestStatus: (id) => myRequestStatus(wallet, id), // required when queries is true
  txStatus: (txids) => myTxStatus(wallet, txids),     // required when queries is true
  recordedAnswer: myRecordedAnswer, // required when lifecycle is true (section 7)
);

final opened = await connector.open();
if (opened is Refused) {
  // The store failed or holds a blob this version cannot read. The
  // connector refuses everything else and leaves the store as it is. To
  // start over, delete the entry through your store and create a new one.
}
connector.start(); // polls the mailbox; stop() / dispose() end it
```

`start()` polls every 2 s during a pairing, while a frame waits to be sent,
and for 120 s after `start()`, `onForeground()`, a confirmed pairing, a
frame sent or a frame from the app; otherwise every 5 s. A poll reads the next mailbox
id, and goes on while it finds frames. To find frames past ones the directory
lost, every 60 s one reads the next four ids and those passed over, and at
the start and every 30 minutes one reads the next 65. Reading an id costs
9511 bytes (CONNECT §5.2), so an hour with nothing happening costs about
9.7 MB, and twice that once the session has rekeyed, when each poll reads the
ids of two epochs. Call `stop()` when the wallet locks or leaves the screen.
Answers do not wait for a poll.

`network`: `Network.main`, `Network.test`, or `Network.regtest` for a local
development chain (CONNECT §6.1). Regtest addresses are checked against
regtest's own encodings (`uregtest…`, `zuregtest…`). An app refuses a
regtest wallet in its release builds; do not offer regtest in yours.

`maxPayments`: when your signer limits one transaction (an offline or
hardware signer with an output or request-size cap), set the largest number
of payees you can pay in one transaction, at least 2 and only with
`multiRecipient`. The app then splits its payments into several requests of
at most that many, and the core refuses any request above it before it
reaches your queue (CONNECT §6.1, §6.2 rule 10). Leave it 0 when you have
no limit beyond the protocol's.

Call `open()` before anything else; every other action is refused until it
succeeds, so nothing overwrites a session it has not loaded.

## 6. Pair

```dart
final o = await connector.pairFromOfferText(scannedText);
switch (o) {
  case Done(:final value): showWaiting('Connecting to $value…'); // the offer's app name
  case Refused(:final cause): showError(cause); // expired, malformed, wrong key
  case Deferred(): showWaiting('Mailbox unreachable, retrying…');
}
```

`connector` is a `ChangeNotifier`. When `connector.phase` becomes
`WalletPhase.confirming`, show `connector.confirmationCode` and
`connector.app!.appName`; the app shows the same six digits. Then:

```dart
await connector.confirm(); // codes match: the session is persisted
await connector.reject();  // codes differ: the app is told to forget it
```

Nothing is written to the store before `confirm()`. With `lifecycle` it also
tells the app that you confirmed (§6.7), before anything else is sent or read.

### Same-device handoff

With a `ZeconnectSession`, use the screens or `SessionHandoff` (see
Same-device handoff above). Driving a connector directly, take offers and wakes from
`ZeconnectHandoff.instance.events` (or, for an intent or link your own
code receives, these helpers, which refuse anything that is not exactly
an offer text; `HandoffRefused.reason` is safe to show), then pair as
above:

```dart
// Android: the zeconnectOfferExtra ('zeconnect.extra.OFFER') String of a
// zeconnectPairAction ('zeconnect.action.PAIR') intent.
final text = offerFromIntentExtra(extraFromNative); // null -> refused

// iOS: your Universal Link prefix, as you publish it to apps.
const myLinkPrefix = 'https://wallet.example/zeconnect/pair';
final text2 = offerFromLink(incomingLink, myLinkPrefix);
```

Starting the handshake on arrival is allowed; the confirmation code is the
person's consent, and the sender, holding the offer, reads your
WalletHello before then.

### Approving without a code

When the offer was handed over and you can return to the app that sent it,
the app can skip the code (CONNECT §2.2). Declare `handoffReturn: true` in
your WalletHello and say how the offer arrived:

```dart
// iOS: canReturn is always true for a Universal Link.
// Android: true only when the offer's launchedFrom is non-null.
await connector.pairFromOfferText(offer.text, handedOver: true, canReturn: offer.launchedFrom != null);
```

The two apps then take turns in the foreground, so neither needs the
network while the other is in front. Once message 1 is stored,
`connector.wake` is set (and `notifyListeners` fires): take it and open it
at once; the app reads message 1, answers, and wakes you back. When a wake
reaches you, or the person switches back to you, call `onForeground()`:

```dart
final wake = connector.takeWake();
if (wake != null &&
    !await ZeconnectHandoff.instance.deliverWake(wake, toPackage: offer.launchedFrom)) {
  await connector.reject(); // no app took it
}

// The app wakes you with the same intent or link as its offer, carrying
// wakeText ('zeconnect1w') in place of the offer text: a WakeReceived on
// ZeconnectHandoff.instance.events.
await connector.onForeground();
// and on AppLifecycleState.resumed:
await connector.onForeground();
```

A wake carries nothing and anyone can send one: it only makes you read the
mailbox for the pairing in progress. Until `onForeground()` the pairing
reads nothing more.

Once `phase` is `confirming`, `connector.handoff` says which screen to show.
When it is set, show `connector.app!.appName` and the return target with
Approve and Reject, and no code. On Android the target is
`launcherName(await ZeconnectHandoff.instance.appLabel(package), package)`, the
launching package's label and the package. On iOS it is the host of
`connector.app!.returnLink`, which the offer's sender wrote: show it as the
app's claim, never as where the offer came from. Say on both that the person
approves only if they just tapped Connect in that app. Show the time left on the
Approve button: `connector.approveSecondsLeft` counts down from
`approveTimeout` (120 s by default) after the offer was read, never past
the offer's expiry, and past
`connector.approveBy` `confirm()` is refused with
`ConnectErrorExceptionExpired` and `poll()` drops the pairing, telling
the app. `confirm()` persists the session and returns the
`HandoffReturn`:

```dart
final o = await connector.confirm();
if (o case Done(value: final ret?)) {
  if (!await ZeconnectHandoff.instance.deliverReturn(ret, toPackage: offer.launchedFrom)) {
    await connector.revoke(); // no app took it
  }
}
```

`deliverWake` and `deliverReturn` open the link with `universalLinksOnly`
on iOS, and on Android start the explicit intent `zeconnect.action.RETURN`
with the text in `zeconnect.extra.RETURN` to the launching package. They
send only a return text or `wakeText`, and on iOS only an https link whose
fragment is that text.

A second handed-over offer that arrives before the first is confirmed,
at any point from its arrival to the approval, is refused with `ConcurrentOffers`, and the first is dropped with it: tell the
person that two apps tried to connect at once.

## 7. Approve requests

`connector.requests` is the queue for your approval screen, oldest first.
Each `IncomingRequest` has `requestId`, `uri` (ZIP 321, with any memos) and
`payments` (address, `amountZat`, `label`, `memo` and `message` for every
payee, already checked by the core: a Unified Address with an Orchard receiver, your
network, within the app's declared limit, a clean label of at most 96
bytes). Pay each address's Orchard receiver into Ironwood, never its
Sapling or transparent receiver (CONNECT §6.2 rules 1, 7, 9). A `label` is
the app's name for the payee and is not verified: show it beside the
address, never instead of it. Show the whole memo, which the payee receives,
and the whole message; the total and the fee; and `connector.app!.appName` as
a name the app gave itself (rule 13). Answer `NotBuilt` for a request you
cannot show whole. The app chooses when a request arrives: do not let your
Approve button appear where another button was a moment before, or take a tap
the moment a screen opens by itself.

A request can end by itself: it expires, the app withdraws it, or the pairing
ends. It then leaves `requests`; close its approval screen, which
`connector.signingBar(requestId)` tells why. Before you sign, call
`connector.markSigning(requestId)` and sign only on `Done`. It is the one check
that nothing ended the request meanwhile. Once it passes, signing has begun,
and only your answer ends the request.

Nothing tells the wallet that a request waits: there is no push (CONNECT
§3), so it learns of one only when it reads the mailbox. Call
`connector.onForeground()` on `AppLifecycleState.resumed` and when the wallet
unlocks (with a `ZeconnectSession`, `ZeconnectRequestSurfacer` does the first
and `openForRequests()` starts polling at the second).

Each pairing names the app's mailbox route in the offer: the directory URL,
an Oblivious HTTP relay, and the hash of the directory gateway's key
configuration (CONNECT §2, §3.1). The wallet fetches the key configuration
once through the relay, with GET on the URL it POSTs to, uses it only when
its hash is the offer's, and POSTs every mailbox operation, sealed, to the
same URL. It never contacts the directory itself. Send these over the
wallet's own anonymising route (Tor) if it has one: pass
`ZeconnectSession(httpClient: ...)` a function that makes an `http.Client`
on that route (or `WalletConnector(httpClient: ...)` one client), which each
connection closes when it ends. The client must not follow redirects: a
3xx, or an answer that reports another final URL than the request's, is a
lost answer. The relay sees every request's address and
time. The relay in the offer is the app's choice, so without a relay of its own
the wallet's IP address goes to the relay the app named, which sees both the app
and the wallet. Set your own with
`ZeconnectSession(ohttpRelay: 'https://...')` (or
`WalletConnector(ohttpRelay: ...)`), a relay you chose, to keep them apart. It must forward to any directory that
opts in, at `{ohttpRelay}/{directory}`, answer a GET there with the
directory's key configuration (payjoin-mailroom's relay offers only a tunnel
for that, which this package does not open), and be run by neither the
directory's operator nor the app's relay operator. The offer's relay is then
never used, also when yours fails. In development, an app pointing at
`http://127.0.0.1:…` works only for a wallet on the same machine or
simulator; a wallet on a phone or another emulator needs addresses it can
reach (a LAN address, or `adb reverse tcp:<port> tcp:<port>` for both the
directory and the relay port on an Android emulator). `http://` URLs need a
`DEV_RELAY=1` (default) build on both sides.

Show `connector.requestCode(r.requestId)` on the approval screen: four
characters the app shows beside the same request, so the person can see
that this screen is the request the app sent (CONNECT §6.2.1). It is
derived from session secrets the mailbox never sees. It does not replace
showing the payees; their addresses and amounts are already authenticated
by the session.

Pay all of them in one transaction or none, and pay exactly them: each
address its amount, one output per payment, nothing merged, split or added
besides your change and the fee (CONNECT §6.2 rule 9). If your wallet cannot
build exactly that transaction, answer `NotBuilt`.

Write down that a request is being signed, durably, before you call
`markSigning`, with a height after which nothing you sign for it can be
mined, and write each answer before you send it. A process
that dies between signing and answering then finds the request still in
`connector.requests` on restart (it stays there until answered) together
with your record, and answers from the record: `BuiltUnsent` (with the
txid if you stored it) for one marked as signing, never the approval
screen again, since the transaction may already be on the network.

```dart
// on start, after open(): answer what was decided before a restart
for (final r in connector.requests) {
  final rec = await myRecords.read(r.requestId);
  if (rec == null && !r.signing) continue; // never decided: show it
  // signing began, and its outcome or the whole record is missing: in doubt
  final doubt = rec == null || rec.signing;
  await connector.answer(r.requestId, doubt ? BuiltUnsent(txid: rec?.txid, reason: 'interrupted') : rec.answer);
}

for (final r in connector.requests) {
  if (connector.signingBar(r.requestId) != null) continue;
  final decision = await showApproval(r.payments);
  if (!decision.approved) {
    await myRecords.write(r.requestId, const Declined());
    await connector.answer(r.requestId, const Declined());
    continue;
  }
  // durable, before signing: the scanned height, the last height the
  // transaction can be mined at, and what it pays
  await myRecords.markSigning(r.requestId, await myWallet.signingWindow(r.payments));
  if (await connector.markSigning(r.requestId) is! Done) {
    // expired, withdrawn, or the pairing ended: nothing was signed
    await myRecords.write(r.requestId, const NotBuilt('ended before signing'));
    continue; // the next poll answers it
  }
  final built = await myWallet.buildAndSign(r.payments);
  if (!built.ok) {
    // stopped before any transaction was signed
    await myRecords.write(r.requestId, NotBuilt(built.error));
    await connector.answer(r.requestId, NotBuilt(built.error));
    continue;
  }
  final sent = await myWallet.broadcast(built.tx);
  final answer = sent.ok ? Broadcast(built.txid) : BuiltUnsent(txid: built.txid, reason: sent.error);
  await myRecords.write(r.requestId, answer);
  await connector.answer(r.requestId, answer);
}
```

A request you did not decide is answered by the connector, from your record:
one that ended by itself, one an earlier version saved and the rules now
refuse, and every open one when you disconnect. Record the `NotBuilt` you
return, so a later status query reads the same:

```dart
Future<RecordedAnswer> myRecordedAnswer(PendingRequest r, String reason) async {
  final rec = await myRecords.read(r.requestId); // throwing answers in doubt
  if (rec == null && !r.signing) {
    final answer = NotBuilt(reason);
    await myRecords.write(r.requestId, answer);
    return (answer: answer, deposit: null);
  }
  if (rec == null || rec.signing) {
    return (answer: BuiltUnsent(txid: rec?.txid, reason: 'interrupted'), deposit: rec?.deposit);
  }
  return (answer: rec.answer, deposit: rec.deposit);
}
```

`deposit` is a swap's, with `BuiltUnsent` and `Broadcast` only. A swap in doubt
without one cannot be answered, so it waits; when the pairing ends it is
answered with `unknownSwapDeposit`, so the app still hears that a deposit may
have been signed.

| Answer | Use when | The app |
|---|---|---|
| `Broadcast(txid)` | the transaction was handed to the network | records it as sent |
| `Declined([reason])` | the person said no; nothing was built | may ask again |
| `NotBuilt(reason)` | refused before any transaction was signed | may ask again |
| `BuiltUnsent({txid, reason})` | signed, and not known to have reached the network | holds it: neither paid nor retried |

**In doubt, answer `BuiltUnsent`.** A broadcast that errored, timed out or
was interrupted may still land; answering `NotBuilt` for it lets the app
make the same payment twice. Pass the txid whenever you have it; without it the
app has nothing to look for in your history.

`Broadcast` takes the 32-byte transaction id **in explorer byte order**:
the bytes whose hex a block explorer shows (CONNECT §6.3). librustzcash's
`TxId` holds the other order; send `txid.as_ref()` reversed, or hex-decode
`TxId::to_string()`. Each request is answered once; a second answer is
`Refused`. Keep your record of every request you signed a transaction for:
the app may ask about it later (section 8).

### Requests saved by an earlier version

`open()` checks every saved payment request against the current payee rules.
One with a payee they refuse, or with a memo or message that version did not
keep, is never in `requests`; the next poll answers
it. `ZeconnectSession` sends what your record says, or not built when there
is no record, since it records a request before it signs. A `WalletConnector`
of your own asks `recordedAnswer`; without that handler it uses
`requestStatus`, and answers built-unsent (in doubt) for a request reported
unknown. Return `NotBuilt` only when you know nothing was signed.

Saved swap requests are checked the same way. One the rules refuse has
`refused` set in `swapRequests`: never offer it for approval. The next poll
answers it from your record; when that says a deposit was built and not where
it went, it stays there for you to answer with `answerSwap`.

A pairing saved by a version without `lifecycle` keeps working as it was made:
its requests have no end time and cannot be withdrawn. An earlier version
cannot read the state this one saves.

## 8. Answer status queries

The app holds no keys and cannot read your history. When your `WalletHello`
sets `queries`, it asks you, and the connector calls your handlers while it
polls and sends what they return. Read only your own scanned state: never
look a queried txid up on a server.

Queried txids, and every txid you answer, are in explorer byte order. A
history read from librustzcash keeps the digest order: a stored `TxId`'s
bytes, or `hex::encode` of them (as a `transactions` table row holds it),
are the reverse. Reverse each stored id before you match it against a
queried txid or send it; matched unreversed, every transaction reads as
`absent`.

```dart
import 'dart:typed_data';

import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has, for the two status queries.
abstract class MyStatusWallet {
  /// What you recorded for this request: signing before you signed, and
  /// `recordFor(answer)` with each answer. Null when you decided nothing.
  Future<RequestRecord?> recordOf(Uint8List requestId);

  /// The account's transactions by id, lower-case hex in explorer byte
  /// order; throws when they cannot be read.
  Future<Map<String, HistoryTx>> history();

  /// Scanned to the chain tip, with no block left out.
  Future<bool> fullyScanned();
}

Future<RequestReport> myRequestStatus(MyStatusWallet wallet, Uint8List requestId) async =>
    requestReport(await wallet.recordOf(requestId), wallet.history);

Future<List<TxReport>> myTxStatus(MyStatusWallet wallet, List<Uint8List> txids) async {
  final scanned = await wallet.fullyScanned();
  return txReports(txids, fullyScanned: scanned, history: scanned ? await wallet.history() : const {});
}
```

Section 5 passes both to the connector. `requestReport` and `txReports` give
the answers of the table below. If you write your own: a
request you recorded as signing is `builtUnsent`, and so is one whose
broadcast did not succeed while its transaction is unmined in your history. A
wallet's history holds a transaction it built whether or not it reached the
network, so finding it there is not a broadcast. Return a swap's
`SwapDeposit` as `RequestReport(deposit: ...)`, exactly as its answer
carried it.

A doubt must end (CONNECT §6.3): `settleDoubt` does it for a record that kept a
`SigningWindow`, once you scanned past the last height the transaction could be
mined at. It finds the transaction in your history, or says not built.
`ZeconnectSession` calls it on each query.

**In doubt, answer `builtUnsent` and `unread`.** Those two are the answers
that cannot make the app pay twice:

| Query | Answer | Only when |
|---|---|---|
| request | `declined`, `notBuilt` | you know no signed transaction for it exists |
| request | `unknown` | you hold no record; the connector answers `waiting` while the request is undecided, the core refuses `unknown` for a request this session received, and afterwards refuses that request if it arrives |
| request | `builtUnsent` (txid or none) | anything else you cannot place: signed but outcome unknown, or your record cannot be read |
| request | `broadcast`, `mined`, `expired` | your history shows that transaction so |
| tx | `absent` | you read your whole history and it holds no such transaction |
| tx | `unread` | your history is not fully scanned, or the read failed |

The app treats `unread` as no information and never as `absent`; answering
`absent` for a transaction you have not scanned lets the app clear a send
that may still land. `receivedZat` is what the transaction added to the
account you use for this session: its balance change when above zero, else
0, and 0 for `absent` and `unread`.

The connector enforces the fallbacks: a handler that throws, a `txStatus`
list of the wrong length, or an answer the core refuses is sent as
`builtUnsent` with no txid, or as `unread` for every txid, and
`connector.lastError` says why. A query is answered once; if the process
dies before the answer is saved, the query frame is still in the persisted
inbox and the handler runs again on the next poll.

## Access modules (optional)

Apps that are not payment apps (explorers, sites, dapps) ask for access
modules (docs/ACCESS.md): the session's own address, a sign-in, history.
Set `access` in your hello, list the modules
you offer in `accessModules`, and pass a handler for each one you answer
without the person: `sessionAddress` for `address`, `history` for
`appHistory` and `fullHistory`. A missing handler
is refused when the connector is made. `viewOnly` also pairs apps whose
hello asks for no payments; the core refuses every payment request in such
a session.

The person decides `accessRequests` and `signInRequests`, which persist
until answered. A request that asks for nothing you offer and the session
lacks is answered at once, without a screen. A sign-in past its end leaves
`signInRequests` and is answered declined. The oldest leaves too, without an
answer, when the app opens more than 16 queries: the core has forgotten it.

```dart
import 'dart:typed_data';

import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has, for the modules it offers.
abstract class MyAccessWallet {
  /// A fresh Unified Address of the account, with an Orchard receiver: used by no other session.
  Future<String> newShieldedAddress();
  Future<HistoryPage> history(HistoryScope scope);
  Future<Uint8List> seed();
}

WalletConnector accessConnector(MyAccessWallet wallet, WalletStore store) => WalletConnector(
      wallet: const WalletHello(
        walletName: 'My Wallet',
        network: Network.main,
        multiRecipient: true,
        nu63: true,
        queries: false,
        maxPayments: 0,
        swaps: false,
        handoffReturn: false,
        access: true,
        viewOnly: true, // also pairs apps that ask for no payments
      ),
      store: store,
      accessModules: AccessModule.address | AccessModule.signIn | AccessModule.appHistory,
      sessionAddress: wallet.newShieldedAddress, // asked once per session
      history: wallet.history, // throws: answered unread
    );

/// After a poll: the person decides what waits.
Future<void> decide(WalletConnector c, MyAccessWallet wallet, {required bool Function(int module) approve}) async {
  for (final r in c.accessRequests) {
    var chosen = 0; // none preselected (ACCESS §2.2)
    for (final m in [AccessModule.address, AccessModule.signIn, AccessModule.appHistory]) {
      if (r.modules & c.accessModules & ~c.grantedModules & m != 0 && approve(m)) chosen |= m;
    }
    await c.grantAccess(r.requestId, chosen);
  }
  for (final s in c.signInRequests) {
    // show s.request.origin
    final ok = approve(AccessModule.signIn);
    await c.answerSignIn(s.queryId, approved: ok, seed: ok ? await wallet.seed() : null);
  }
}
```

- `grantAccess(requestId, chosen)` grants only modules the request asked for
  and you offer, on top of what the session holds; `0` declines.
  `fullHistory` needs the person's `since`.
- `withdrawAccess(modules)`, from your settings, narrows the grant. The
  session stays paired; `revoke()` ends it. A module you stop offering
  leaves the grant at the next answer.
- `answerSignIn` with a seed signs with a key derived for that origin
  alone. Past the request's `expires` it is refused; answer it declined.
- The session address is asked once and kept, and asked again only when the
  kept one is an address the core refuses. `answerAddress` has no
  unread answer: a handler that throws, or an address with a transparent
  receiver, leaves the query unanswered and the next one asks again.

## 9. Outcomes

Every action returns one of three outcomes:

| Outcome | Meaning | What to do |
|---|---|---|
| `Done(value)` | finished | nothing |
| `Refused(cause)` | refused; repeating it unchanged will not help. `cause` is a `ConnectErrorException` (protocol rule), a `StateError` (wrong phase), or the store's exception | show it |
| `Deferred(cause)` | the mailbox was unreachable | nothing: the frame is in the persisted outbox and the next `poll()` sends it |

`connector.lastError` holds the last refusal or mailbox failure, including
those met while polling (for example a request the core refused because an
address is for another network; such a request never reaches the queue).
A mailbox failure is cleared by the next poll that fetches from the
mailbox (while handshaking or paired) and gets its answers.

## 10. Disconnect

```dart
await connector.revoke(); // offers nothing more, reads a last time (a few ids), answers what is open, sends Revoke
```

It reads the mailbox once, answers every request without a result from
`recordedAnswer` (section 7), and then revokes, in that order; offline all of
it is stored and the next poll sends it. Call it also before you erase the
wallet or the account the pairing pays from.

When the app revokes, the next poll sets `phase` to `WalletPhase.idle`,
`ended` to `SessionEnd.byApp`, clears the queue and deletes the store
entry. When frames the app sent before its Revoke are still unread, that poll
reads them first; if it is cut short, `endingByApp` is true, no request is
offered or passes `markSigning`, and the next poll goes on. Rekeys (§5.3) are answered and started automatically, and an offer
of yours that goes 14 days unaccepted is sent again with the same key. When
your accept of the app's offer never reached it, the app's re-sent offer
draws a copy of the accept, and the session carries on.

## Testing your wallet

`package:zeconnect_wallet/testing.dart` plays the app: `TestApp` pairs over
a real mailbox (`startTestMailbox`, the `zeconnect-mailbox` and
`zeconnect-ohttp-relay` binaries from `$ZC/mailbox`) and sends requests and queries through the same core, so
your tests import nothing from `src/`. `app.withdraw(id)` takes a request back,
and `app.request(..., expires: ...)` sets its end time:

```dart
import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/testing.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

const zc = String.fromEnvironment('ZC'); // your zeconnect checkout

void main() {
  late TestMailbox mailbox;
  setUpAll(() async {
    loadZeconnectLibrary(hostLibraryPath: '$zc/ffi/target/debug/libzeconnect_ffi.dylib');
    mailbox = await startTestMailbox('$zc/mailbox/target/debug/zeconnect-mailbox', 18800);
  });
  tearDownAll(() => mailbox.kill());

  test('pairs and receives a request', () async {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final app = TestApp(mailbox.route, () => now); // relay on 18801
    final w = WalletConnector(
      wallet: const WalletHello(walletName: 'W', network: Network.test, multiRecipient: true, nu63: true, queries: false, maxPayments: 0, swaps: false, handoffReturn: false),
      store: MemoryWalletStore(),
    );
    await w.open();
    await w.pairFromOfferText(await app.offer());
    expect(await app.acceptMsg1(), isTrue);
    await w.poll();
    expect(w.confirmationCode, app.code);
    await w.confirm();
    const payee = 'utest1dgxp9ecyjckf62qra442g6dhhsgn6eer85eje7d279zjnyawqmh8dp70lrx82advlw5es3d5c3meyh39rc50c55xyeh6clmugg5hgwga';
    await app.request([const PaymentSpec(address: payee, amountZat: 1000, label: null)]);
    for (var i = 0; i < 20 && w.requests.isEmpty; i++) {
      await w.poll();
    }
    expect(w.requests.single.payments.single.amountZat, 1000);
    w.dispose();
  });
}
```

Run it with `flutter test --dart-define=ZC=$ZC` after `ffi/tools/build-native.sh
package` and `(cd $ZC/mailbox && cargo build)`; the host library must come
from a `DEV_RELAY=1` build for the `http://` mailbox.

## Tests of this package

```sh
(cd ../../ffi && cargo build --features dev-relay)
(cd ../../mailbox && cargo build)
../../ffi/tools/build-native.sh package
flutter test     # real mailbox on 127.0.0.1:18791..18798 (ZECONNECT_*_TEST_PORT defines), real core
flutter analyze
```

The Android and iOS code builds into [`example/`](example), here with the
libraries `ffi/tools/build-native.sh stage` builds from this checkout:

```sh
export ZECONNECT_NATIVE_DIR=$PWD/../../ffi/target/native-release/stage
(cd example && flutter build apk --debug)
(cd example/android && ./gradlew :zeconnect_wallet:testDebugUnitTest)
(cd example && flutter build ios --simulator --no-codesign)
```
