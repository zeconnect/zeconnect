# zeconnect_wallet reference

Every setting, hook and rule of the package. Start with the
[README](README.md). "CONNECT", "SWAP" and "ACCESS" are the specifications in
[docs/](../../docs).

**There are two ways to use the package:**

- **`ZeconnectSession` with its screens.** Recommended. It covers one pairing,
  the approval screens, the records and the app's questions.
- **`WalletConnector` directly.** For your own screens, or several paired apps.
  See [Use the connector directly](#use-the-connector-directly).

## Add the package

```yaml
dependencies:
  zeconnect_wallet:
    git:
      url: https://github.com/zeconnect/zeconnect.git
      path: dart/zeconnect_wallet
      ref: zeconnect_wallet-v0.2.1
```

- **iOS:** target iOS 15 or later. Set `IPHONEOS_DEPLOYMENT_TARGET` to 15.0 in
  Xcode and, with CocoaPods, `platform :ios, '15.0'` in `ios/Podfile`. If Xcode
  refuses a pod with a lower target, add:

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

- **Android:** nothing to change.
- **Desktop:** no library is included. Pass your own as `hostLibraryPath`, or
  leave the feature off there.

The first build downloads the native library from the GitHub release and accepts
it only if its SHA-256 matches [`native/SHA256SUMS`](native/SHA256SUMS). Later
builds use the cache. `ZECONNECT_NATIVE_BASE_URL` names another place to
download the same files from.

`main` has no release yet, so
[build its library from source](#build-the-library-from-source).

If your app linked the library itself before, remove
`android/app/src/main/jniLibs/*/libzeconnect_ffi.so`, `ios/rust/`, and the
`-force_load`, `DEAD_CODE_STRIPPING` and `STRIP_STYLE` lines in your xcconfig
files.

### Update from an earlier version

| From | What changed |
|---|---|
| 0.2.0 and 0.2.1 | Saved pairings still open. Once `main` has saved one, 0.2.0 and 0.2.1 cannot open it. |
| 0.2.0 and 0.2.1 | A request can pay a transparent address. Its payment has `transparent` set: say on your approval screen that it is public. |
| 0.2.0 | A saved swap request that the rules now refuse has `refused` set. Never offer it for approval. |
| 0.2.0 | When the mailbox already holds other data under a message's id, the message is dropped and reported in `lastError`. The next ones are still sent. |
| 0.1.1 | A Unified Address needs an Orchard receiver, and Sapling addresses are refused. Saved requests with such a payee are answered, not shown. |
| 0.1.1 | `AccessModule.canPay` and its handler are gone. |
| 0.1.1 | The wallet reads the mailbox's key through the relay and follows no redirect. |

A pairing made without `lifecycle` keeps working, but its requests have no end time
and cannot be taken back.

## Load the library

```dart
import 'package:flutter/widgets.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

void main() {
  loadZeconnectLibrary();
  runApp(const WalletApp()); // the wallet's own root widget
}
```

- `tryLoadZeconnectLibrary` does the same without throwing. Use it to leave the
  feature off on a device with no library.
- A release app refuses a debug library with a `StateError`.
- In `flutter test`, pass `hostLibraryPath:
  '$ZC/ffi/target/debug/libzeconnect_ffi.dylib'` or
  `--dart-define=ZECONNECT_LIBRARY=<path>`. `$ZC` is your zeconnect checkout.

## Quick start

This is [`example/lib/wallet_session.dart`](example/lib/wallet_session.dart).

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

- `openConnect(context)` opens Connect an app from your own screens.
- `canSurface` on the surfacer: return false while the wallet is locked.
- While the wallet is locked, an app's connection offer waits. It continues
  when the wallet opens, or is refused if it expired.
- `openForRequests()` also sends what waited while the phone was offline.

### Hello

`WalletHello` tells the app what your wallet can do.

| Field | Set it to |
|---|---|
| `network` | `Network.main` or `Network.test`. `Network.regtest` is for local development; release apps refuse it. |
| `multiRecipient` | true if you pay every payee of a request in one transaction |
| `nu63` | true if you pay Orchard receivers into Ironwood (ZIP 326) |
| `maxPayments` | the most payees your signer can pay in one transaction, at least 2. 0 means no limit. Needs `multiRecipient`. |
| `queries` | true. You answer the app's status questions. |
| `lifecycle` | true. Requests then have an end time and can be taken back. Needs `queries`. |
| `swaps` | true only if you run USDC swaps ([SWAP](../../docs/SWAP.md)) |
| `handoffReturn` | true if you return to an app on the same phone |
| `access`, `viewOnly` | see [Access modules](#access-modules-optional) |

### Ledger

`WalletLedger` answers from your own scanned state, never from a server. Every
txid is lower-case hex in explorer byte order.

| Method | Returns |
|---|---|
| `Future<Map<String, HistoryTx>> history(String account)` | every transaction by txid: `HistoryTx(minedHeight:, expired:, balanceDelta:)`. Throw if you cannot read it. |
| `bool fullyScanned(String account)` | whether you scanned to the chain tip |
| `Future<int> scannedTo(String account)` | the height up to which no block is missing |
| `Future<int> expiryHeight(String account)` | the expiry height of a transaction built now |
| `Future<List<MinedPayment>> paying(String account, List<(String, int)> outputs)` | the mined transactions, `(txid:, height:)`, that pay all of these addresses and zatoshi amounts |

- **`paying`:** compare receivers, not address text. Compare the Orchard
  receiver of a Unified Address, or a transparent address as it is, with the
  receiver each output paid. Throw if you cannot tell. An empty list tells the
  app it was not paid.
- **Expiry:** never build a request's transaction without an expiry height.
  Nothing is signed if `expiryHeight` throws or is not above `scannedTo`.

### Screen hooks

| `ZeconnectWalletUi` | Required | What it does |
|---|---|---|
| `accountId` | yes | The account a new pairing pays from. Null while none is open. |
| `preparePayment` | yes | Prepares one unsigned transaction that pays exactly the request. Returns its fee, total, `send` and `release`. Throw `CannotPay(reason)` if you cannot build it. |
| `prepareSwap` | with `swaps` | Gets a quote that sends exactly `zat`. Returns the `SwapDeposit`, your name for the asset (`USDC on Base`), the quoted receipt, fee, total, expiry, `send` and `release`. Throw `CannotPay` unless exactly one of your provider's assets matches the request's `asset`. |
| `formatZat` | no | How an amount is shown. The default is exact ZEC. |
| `scanOffer` | no | Your QR scanner. Without it, the person pastes the code. |
| `strings` | no | All text on the screens. Subclass `ZeconnectStrings` to translate it. |

- **`send`** is the only place to sign. It runs after the last check that the
  request is still open. It returns one of:

  | `SendEnd` | Meaning |
  |---|---|
  | `broadcast` | handed to the network |
  | `storedNotSent` | signed, and not known to have reached the network |
  | `beforeSigning` | nothing was signed |

- **Memos:** send each payee the `memo` in `request.payments`, and no other. If
  you read `request.uri` with your own ZIP 321 reader, pass its result to
  `outputsMismatch`, as the quick start does.
- **Swaps:** set `SwapDeposit.quoted` when you know what the quote delivers. The
  review shows it beside what the app says is owed.
- **Look:** the screens use your app's `Theme`. `ZeconnectKeys` names the
  widgets for your tests.

### What the screens already do

- **Show the whole request:** every payee with amount and address, the whole
  memo and message, the fee, and a short code the app shows too. Labels and the
  app's name are marked as the app's own words.
- **Prevent accidental approval:** Approve and Decline appear together, once the
  fee is known. An approving button works only after 0.8 seconds in front.
- **Keep one review open at a time.** Going back answers nothing: the request
  stays under Connect an app.
- **Check again before signing.** A request that expired, was withdrawn, or lost
  its pairing sends nothing, and the review says why. A swap quote is not paid
  after it expires.
- **Survive a crash.** The answer comes from the record. If a payment's record
  is lost after signing began, the app is told it may have been sent. A swap in
  that state stays listed until the pairing ends. Neither can be declined.
- **Refuse a swap they cannot record.** Nothing is signed, and the review says
  so.

### What is stored

While paired, `SecretStrings` holds the pairing, its account and a record of
each answered request:

- Records of payments that may have been signed stay until the pairing ends.
- Of the requests that ended with nothing signed, the latest 2048 stay.
- When the pairing ends, the account and all records are deleted. Messages not
  yet sent or deleted from the mailbox stay until that is done.

## Keep the session out of backups

Each message uses a key made from a counter. A restored old copy of the session
uses the same keys again for other messages, and the mailbox could then learn
how two messages differ (CONNECT §3). So no copy may leave the phone. Someone
who gets a new phone pairs again.

This applies to everything the package writes through `SecretStrings` or
`WalletStore`.

**iOS:** store it as a `ThisDeviceOnly` Keychain item that does not sync to
iCloud. **Android:** a failed read must throw, not erase. With
`flutter_secure_storage` 11.2.0, the options in this store do both. Any storage
that writes one key in one step works.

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

**Android also needs its manifest set,** since backup and phone transfer copy
app data. In `android/app/src/main/AndroidManifest.xml`:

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

You need both files: from Android 12, some phones ignore `allowBackup="false"`
when moving to a new phone. If your wallet backs up other data, keep
`allowBackup` on and exclude `sharedpref` in both sections, and in a
`fullBackupContent` file for Android 11 and earlier.

## Block overlays on Android

Another app may be allowed to draw over yours. It could cover the approval text
and leave only the button. The package cannot prevent this, so add this code to
the activity that shows the approval screens:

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

And in your manifest:

```xml
<uses-permission android:name="android.permission.HIDE_OVERLAY_WINDOWS" />
```

## Apps on the same phone

An app on the same phone opens your wallet with its offer. The person approves,
with no QR code and no code to compare (CONNECT §2.1, §2.2). The quick start
already does this.

- The approval screen says which app opened the wallet. Android names it. iOS
  does not, so the screen shows the app's website as an unchecked claim.
- After approval the wallet returns to the app. If no app takes the return, the
  pairing is removed and Connect an app says so.

### Android

Nothing to add. The package's manifest declares the activity that receives
offers.

- From Android 14 the system can name the app that opened yours. Without that
  name, both apps show a code to compare.
- Any app can start this activity, so the package checks what it receives.
- To leave this feature out of a build:

  ```xml
  <activity android:name="io.github.zeconnect.wallet.ZeconnectPairActivity" tools:node="remove" />
  ```

### iOS

1. Choose a link, for example `https://wallet.example/zeconnect/pair`. Apps need
   it to open your wallet.
2. Add `applinks:<host>` to your Associated Domains entitlement.
3. Serve this file at `https://<host>/.well-known/apple-app-site-association`,
   without redirects:

   ```json
   {"applinks":{"details":[{"appIDs":["TEAMID.your.bundle.id"],
     "components":[{"/":"/zeconnect/pair","comment":"zeconnect handoff; the offer is in the fragment"}]}]}}
   ```

4. Pass every Universal Link your app receives to `onLink` in the quick start.
   It returns false for links that are not zeconnect's.
5. Put a page at the link that says your wallet is not installed. It must run no
   script that reads the part after `#`, which holds the offer.

### With your own screens

Use [`SessionHandoff`](lib/src/handoff_channel.dart): `events` brings offers and
refusals, `pair` and `confirm` pair and return, `returnTarget` names the app. Set
`usable` to false while the wallet is locked.

## Protect the IP address

Your wallet reaches the mailbox through a relay. The app chooses it, so whoever
runs it can see your user's IP address and when the wallet is in use. Two ways
to avoid that:

- **Tor:** pass `ZeconnectSession(httpClient: ...)`, a function that makes an
  `http.Client` on your Tor route. It must not follow redirects.
- **Your own relay:** pass `ZeconnectSession(ohttpRelay: 'https://...')`. The
  app's relay is then never used, even when yours fails.

`WalletConnector` takes the same two settings; its `httpClient` is one client, not
a function.

Your own relay must:

- forward to any mailbox that allows it, at `{ohttpRelay}/{directory}`
- answer a GET there with that mailbox's key configuration
- be run by neither the mailbox's operator nor the app's relay operator

We know of no public relay that does this yet. The relay in this repository
serves one fixed mailbox only, and payjoin-mailroom's relay offers the key only
through a tunnel, which this package does not open.

## Disconnect

`session.disconnect()` ends the pairing and tells the app what became of each
open request. Before you erase the wallet or the account, wait for its result:

- `Done`: finished.
- `Refused`: the pairing is still there.
- `Deferred`: saved, but not sent yet. Keep the storage and call
  `openForRequests()` until `session.connector!.outboxLength` is 0.

When the app ends the pairing, the wallet learns it at the next poll.

## Access modules (optional)

Apps that ask for no payments, such as explorers and websites, can ask for an
address, a sign-in or history ([ACCESS](../../docs/ACCESS.md)). This needs the
connector.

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

- Set `access` in the hello and list what you offer in `accessModules`. Each
  module needs its handler: `sessionAddress` for `address`, `history` for
  `appHistory` and `fullHistory`.
- `viewOnly` also accepts apps that ask for no payments. Every payment request
  in such a session is refused. The package's pairing screen does not say this
  yet, so show it yourself.
- `accessRequests` and `signInRequests` wait for the person. What you do not
  offer is refused without a screen. At most 16 questions stay open: older ones
  are dropped.
- `grantAccess(requestId, chosen)` grants what the person chose. 0 declines.
  `fullHistory` needs the person's start date, `since`.
- `withdrawAccess(modules)` takes access back. The pairing stays.
- `answerSignIn` signs with a key made for that origin alone. It is refused
  after the request's `expires`: answer it declined.
- The session address is asked for once and kept. It must have no transparent
  receiver.

## Use the connector directly

[`WalletConnector`](lib/src/connector.dart) holds one pairing. For several apps,
use one connector per app, each with its own store key.

### Create and open it

```dart
final connector = WalletConnector(
  wallet: const WalletHello(
    walletName: 'My Wallet',
    network: Network.main,
    multiRecipient: true, // you pay every payee of a request in one transaction
    nu63: true,           // you pay Orchard receivers into Ironwood (ZIP 326)
    queries: true,        // you answer status queries
    maxPayments: 0,       // most payees you sign in one transaction; 0 = no limit
    swaps: false,         // you run USDC swaps for the app (docs/SWAP.md)
    handoffReturn: false, // you return to the app by its link
    lifecycle: true,      // you honour end times and withdrawals; needs queries
  ),
  store: SecureWalletStore('zeconnect.app1'),
  requestStatus: (id) => myRequestStatus(wallet, id), // required when queries is true
  txStatus: (txids) => myTxStatus(wallet, txids),     // required when queries is true
  recordedAnswer: myRecordedAnswer, // required when lifecycle is true
);

final opened = await connector.open();
if (opened is Refused) {
  // The store failed or holds a blob this version cannot read. The
  // connector refuses everything else and leaves the store as it is. To
  // start over, delete the entry through your store and create a new one.
}
connector.start(); // polls the mailbox; stop() / dispose() end it
```

Call `open()` first. Everything else is refused until it succeeds. The connector
is a `ChangeNotifier`: listen to it to update your screens.

**Polling.** `start()` reads the mailbox every 2 seconds while pairing, while a
message waits to be sent, and for 120 seconds after activity. Otherwise it reads
every 5 seconds. An idle hour costs about 9.7 MB, or twice that once the session
has changed its keys. Call `stop()` when the wallet locks or leaves the screen,
and `onForeground()` when it returns or unlocks: there is no push, so that is
how the wallet learns of new requests.

### Results

| Result | Meaning | What to do |
|---|---|---|
| `Done(value)` | finished | nothing |
| `Refused(cause)` | repeating it will not help | show the cause |
| `Deferred(cause)` | the mailbox was unreachable | nothing: the next poll sends it |

`connector.lastError` holds the last refusal or mailbox failure.

### Pair with a code

```dart
final o = await connector.pairFromOfferText(scannedText);
switch (o) {
  case Done(:final value): showWaiting('Connecting to $value…'); // the offer's app name
  case Refused(:final cause): showError(cause); // expired, malformed, wrong key
  case Deferred(): showWaiting('Mailbox unreachable, retrying…');
}
```

When `connector.phase` is `WalletPhase.confirming`, show
`connector.confirmationCode` and `connector.app!.appName`. The app shows the
same six digits.

```dart
await connector.confirm(); // codes match: the session is persisted
await connector.reject();  // codes differ: the app is told to forget it
```

Nothing is stored before `confirm()`.

### Pair with an app on the same phone

Offers and wakes arrive on `ZeconnectHandoff.instance.events`. For an intent or
link your own code receives:

```dart
// Android: the zeconnectOfferExtra ('zeconnect.extra.OFFER') String of a
// zeconnectPairAction ('zeconnect.action.PAIR') intent.
final text = offerFromIntentExtra(extraFromNative); // null -> refused

// iOS: your Universal Link prefix, as you publish it to apps.
const myLinkPrefix = 'https://wallet.example/zeconnect/pair';
final text2 = offerFromLink(incomingLink, myLinkPrefix);
```

Set `handoffReturn: true` in the hello, and pair:

```dart
// iOS: canReturn is always true for a Universal Link.
// Android: true only when the offer's launchedFrom is non-null.
await connector.pairFromOfferText(offer.text,
    handedOver: true, canReturn: Platform.isIOS || offer.launchedFrom != null);
```

The two apps take turns in front. When `connector.wake` is set, open it at once.
When a wake reaches you, or the person returns, call `onForeground()`.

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

At `WalletPhase.confirming`, if `connector.handoff` is set, show Approve and
Reject without a code:

- **Who asks:** on Android,
  `launcherName(await ZeconnectHandoff.instance.appLabel(package), package)`. On
  iOS, the host of `connector.app!.returnLink`, shown as the app's own claim.
- **A warning:** approve only if you just tapped Connect in that app.
- **The time left:** `connector.approveSecondsLeft`. It starts at 120 seconds.
  After that, approval is refused and the pairing is dropped.

```dart
final o = await connector.confirm();
if (o case Done(value: final ret?)) {
  if (!await ZeconnectHandoff.instance.deliverReturn(ret, toPackage: offer.launchedFrom)) {
    await connector.revoke(); // no app took it
  }
}
```

If a second offer arrives before the first is approved, both are dropped with
`ConcurrentOffers`. Tell the person that two apps tried to connect.

### Approve requests

`connector.requests` holds the open requests, oldest first, and
`connector.swapRequests` the open swaps. The core has already checked each one.

**On your approval screen:**

- Show every payee's address and amount, the total, the fee, the whole memo and
  the whole message. If you cannot show all of it, answer `NotBuilt`.
- When a payment has `transparent` set, say that its address and amount are public
  on the chain.
- Show `label` beside the address, never instead of it. The label and the app's
  name are the app's own words.
- Show `connector.requestCode(r.requestId)`. The app shows the same four
  characters beside the request.
- Do not put Approve where another button just was, and do not accept a tap the
  moment the screen opens.
- Close the screen when the request leaves `requests`. `signingBar(requestId)`
  says why.

**When you pay:**

- Pay each payee its exact amount in one output, all in one transaction, to its
  Orchard receiver, or to the address itself when the payment is `transparent`.
  Never use the Sapling or transparent receiver of a Unified Address.
- Pay transparent addresses. Every wallet takes them.
- Before signing, save that you are about to sign and the last height the
  transaction can be mined at. Then call `markSigning(requestId)`, and sign only
  if it returns `Done`.
- Save each answer before you send it.
- After a restart, answer from your record. Do not show the approval screen
  again: the payment may already be on the network.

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

| Answer | When | What the app does |
|---|---|---|
| `Broadcast(txid)` | handed to the network | records it as sent |
| `Declined([reason])` | the person said no, nothing was signed | may ask again |
| `NotBuilt(reason)` | stopped before anything was signed | may ask again |
| `BuiltUnsent({txid, reason})` | signed, and not known to have reached the network | waits: neither paid nor retried |

**If in doubt, answer `BuiltUnsent`,** with the txid if you have it. A payment
that timed out may still arrive. `NotBuilt` would let the app pay twice.

**Txids are in explorer byte order.** librustzcash's `TxId` bytes are the other
way round: send `txid.as_ref()` reversed, or decode `TxId::to_string()`.

Each request is answered once. Keep the record of every payment you signed: the
app may ask about it later.

**Requests that end by themselves** are answered through `recordedAnswer`: those
that expired, were withdrawn, were saved by an older version and are now
refused, or were open when you disconnect.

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

- `deposit` is for swaps, with `BuiltUnsent` and `Broadcast` only.
- A swap in doubt without its deposit waits. When the pairing ends, it is
  answered with `unknownSwapDeposit`.
- A swap request with `refused` set is never for approval. If its record says a
  deposit was built but not where it went, answer it with `answerSwap`.
- Without a `recordedAnswer` handler, `requestStatus` is used, and a request it
  does not know is answered `BuiltUnsent`.

### Answer status questions

With `queries`, the app asks what became of a request or a transaction. Answer
from your own scanned state: never look a txid up on a server.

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

`requestReport` and `txReports` choose the right answer. If you write your own:

| Question | Answer | Only when |
|---|---|---|
| request | `declined`, `notBuilt` | you know nothing was signed for it |
| request | `broadcast`, `mined`, `expired` | your history shows it |
| request | `unknown` | you have no record of it |
| request | `builtUnsent` | anything else |
| transaction | `absent` | you scanned everything and it is not there |
| transaction | `unread` | you have not scanned everything, or the read failed |

- **If in doubt, answer `builtUnsent` or `unread`.** These never make the app
  pay twice.
- A transaction in your history is not proof that it was sent. Your wallet also
  lists the ones it built and could not send.
- Reverse librustzcash's stored txids before you compare them. Otherwise every
  transaction looks `absent`.
- For a swap, return its deposit as `RequestReport(deposit: ...)`, exactly as its
  answer carried it.
- `receivedZat` is what the transaction added to the account, or 0.
- `settleDoubt` ends a doubt once you scanned past the last height the
  transaction could be mined at. `ZeconnectSession` does this itself.
- If a handler throws, the connector sends `builtUnsent` or `unread`.

### End the pairing

```dart
await connector.revoke(); // offers nothing more, reads a last time (a few ids), answers what is open, sends Revoke
```

It answers every open request from `recordedAnswer`, then ends the pairing.
Offline, the next poll sends it. When the app ends the pairing, `phase` becomes
`WalletPhase.idle` and `ended` becomes `SessionEnd.byApp`.

## Test your wallet

`package:zeconnect_wallet/testing.dart` has `TestApp`, which plays the app over a
real mailbox. `app.withdraw(id)` takes a request back.
`app.request(..., expires: ...)` sets its end time.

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

Build what it needs, then run it:

```sh
$ZC/ffi/tools/build-native.sh package
(cd $ZC/mailbox && cargo build)
flutter test --dart-define=ZC=$ZC
```

**On a phone or emulator,** `127.0.0.1` is the device itself. Use an address it
can reach, or run `adb reverse tcp:<port> tcp:<port>` for the mailbox and the
relay. `http://` addresses work only with a debug library.

## Build the library from source

On a Mac, with your zeconnect checkout at `$ZC`:

```sh
$ZC/ffi/tools/build-native.sh stage
export ZECONNECT_NATIVE_DIR=$ZC/ffi/target/native-release/stage
flutter build apk        # or appbundle, ios, ipa
```

- **You need:** Xcode, Android NDK 28.2.13676358 (or set `ANDROID_NDK_HOME`),
  and Rust with these targets: `rustup target add aarch64-apple-ios
  aarch64-apple-ios-sim x86_64-apple-ios aarch64-linux-android
  armv7-linux-androideabi x86_64-linux-android i686-linux-android`. The script
  installs uniffi-bindgen-dart 0.1.3 on first use. `UNIFFI_BINDGEN_DART` names
  another copy.
- **After each build,** run `pod install` in `ios/` again.
- **No checksum is checked** for a library you built.
- `PROFILE=debug` builds a debug library, which only a debug app accepts.
- `ANDROID_ABIS="arm64-v8a x86_64"` builds fewer Android types.
- `build-native.sh package` regenerates the Dart binding and builds the library
  for `flutter test`.
