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
by themselves by `ZeconnectRequestSurfacer`. The wallet supplies its hello,
its secure storage, its history, and through `ZeconnectWalletUi` its
account, its proposal and its send. This is the whole integration apart
from same-device handoff
([`example/lib/wallet_session.dart`](example/lib/wallet_session.dart)):

```dart
import 'package:flutter/material.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has: secure storage, its history, its send.
abstract class MyWallet implements SecretStrings, WalletLedger {
  String get networkName; // 'main' or 'test'
  String? get accountId;

  /// One unsigned transaction paying exactly the ZIP 321 request; throws
  /// CannotPay when the wallet cannot build that transaction.
  Future<MyProposal> propose(String account, String zip321Uri);
  Future<SendResult> send(MyProposal p);
  Future<void> discard(MyProposal p);
}

abstract class MyProposal {
  int get feeZat;
  int get totalZat;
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
          handoffReturn: false,
        ),
    },
    secrets: wallet,
    ledger: wallet,
  );
  session.ensureOpen();
  return session;
}

/// The wallet's app: each request the paired app sends opens its review.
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
            onPressed: () => Navigator.of(context).push(MaterialPageRoute<void>(
              builder: (_) => ZeconnectConnectScreen(session: session, ui: MyWalletUi(wallet)),
            )),
            child: const Text('Connect an app'),
          ),
        ),
      );
}
```

Call `session.pause()` when the wallet locks and `session.openForRequests()`
when it unlocks, and return false from the surfacer's `canSurface` while
locked. Coming to the front reads the mailbox: the surfacer does it while
paired, and Connect an app during a pairing. A wake (§2.2) brings the
wallet to the front; one that arrives while the wallet is already in front
is read with `session.connector?.onForeground()`. The example's hello does
not set `handoffReturn`: a wallet that sets it implements `returnToApp`.

The screens draw only from the app's `Theme` (Material widgets, the
`ColorScheme` and `TextTheme`) and bring no fonts, colours or assets.
Every string they show, and every reason they send the app, is a member of
`ZeconnectStrings`: subclass it and return it from
`ZeconnectWalletUi.strings` to translate them. `ZeconnectKeys` names the
widgets for the wallet's own widget and device tests.

What the hooks of `ZeconnectWalletUi` do:

| Hook | Required | What it does |
|---|---|---|
| `accountId` | yes | The account a new pairing pays from; null while none is open. |
| `preparePayment` | yes | Proposes, unsigned, one transaction paying exactly the request (§6.2 rule 9); returns its fee, its total, `send` and `release`. Throw `CannotPay(reason)` when the wallet cannot build exactly that transaction, for example when `outputsMismatch` finds that the wallet's own ZIP 321 reader reads other payments. |
| `prepareSwap` | with `swaps` | Takes a quote sending exactly `zat` (SWAP §2 rule 5); returns the `SwapDeposit`, the quoted receipt, fee, total, the quote's expiry, `send` and `release`. |
| `formatZat` | no | An amount for display; exact decimal ZEC by default. |
| `scanOffer` | no | The wallet's scanner; without it only the field to paste a code into is shown. |
| `returnToApp`, `appLabel` | with `handoffReturn` | Deliver a wake or a return of §2.2 (iOS: a Universal Link only; Android: the RETURN intent to the launching package), and name that package. |
| `strings` | no | The screens' text. |

What the screens decide, so the wallet does not:

- The proposal or quote is taken when a review opens, so the fee shown is
  the fee signed. Until it arrives only Decline acts.
- Each payee is shown with its amount and address; a label is the app's
  claim and is shown above the address, never instead of it. The request
  code of §6.2.1 is shown on both reviews.
- Approving records the request as being signed before `send` runs
  (`payAndAnswer`, `paySwapAndAnswer`); Back is refused until the answer is
  sent. Leaving a review before answering releases the proposal and
  answers nothing: the request stays listed on Connect an app.
- A swap quote at or past its expiry is never paid: the app hears notBuilt.
  A deposit whose fields a result cannot carry (SWAP §2) is refused before
  anything is signed.
- A request the app ends while its review is open sends nothing.
- One review is open at a time; the next opens when it closes.

Sections 1–3 below build and load the native library; sections 4–10
describe the [`WalletConnector`](lib/src/connector.dart) the session is
built on, for a wallet that wants to drive it directly.

## Same-device handoff

An app on the same phone hands the wallet its offer instead of showing a
QR code, and the two take turns until the person approves the app on the
wallet, with no code to compare (CONNECT §2.1, §2.2). The package carries
the platform side; the wallet writes no Kotlin, Swift or channel code
([`example/lib/handoff.dart`](example/lib/handoff.dart)):

```dart
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// Your Universal Link prefix, as you publish it to apps (iOS).
const myLinkPrefix = 'https://wallet.example/zeconnect/pair';

/// Offers and wakes from apps on this phone, and the wakes and returns
/// that go back to them, for [session]. Open your connect screen on each
/// event.
SessionHandoff startHandoff(ZeconnectSession session, void Function(HandoffEvent) openConnect) {
  final handoff = SessionHandoff(session);
  handoff.events.listen(openConnect);
  return handoff;
}

/// iOS: each Universal Link your app receives. False when it is not a
/// handoff link: route it as before.
bool onLink(String link) => ZeconnectHandoff.instance.receiveLink(link, linkPrefix: myLinkPrefix);

/// The connect screen, for a [HandoffOffer]: pair, then on the person's
/// approval confirm, which returns to the app.
Future<void> connect(SessionHandoff handoff, HandoffOffer offer, String account) async {
  await handoff.pair(offer);
  // Once session.connector!.phase is WalletPhase.confirming: when
  // connector.handoff is set, show connector.app!.appName and
  // await handoff.returnTarget() with Approve and Reject; otherwise show
  // connector.confirmationCode. On Approve, or a matching code:
  await handoff.confirm(account);
}
```

[`SessionHandoff`](lib/src/handoff_channel.dart) passes offers and refused
handoffs to `events`, the wake of message 1 to the app as soon as it is
set, and a wake from the app to the session; `confirm` confirms the
pairing and returns to the app. A refused handoff arrives only while
nothing is paired or pairing; a wake or return that reaches no app drops
the pairing (a `HandoffRefusal`, or `Refused` with `HandoffUndelivered`).
Declare `handoffReturn: true` in your WalletHello.

Android: nothing to add. The package's manifest, merged into your app's,
declares an exported activity for `zeconnect.action.PAIR` and a `<queries>`
entry for `zeconnect.action.RETURN`. The activity hands only the
`zeconnect.extra.OFFER` String to Dart, with the launching package when
the app shared its identity (`Activity.getLaunchedFromPackage()`, Android
14 and later), and brings your app's task to the front; it holds the
newest intent in memory until `events` is first listened to. Without a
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

## 1. Build the binding and the native libraries

Prerequisites:

- Rust with these targets: `rustup target add aarch64-apple-ios
  aarch64-apple-ios-sim aarch64-linux-android armv7-linux-androideabi
  x86_64-linux-android i686-linux-android`.
- Android NDK 28.2.13676358, looked for at
  `~/Library/Android/sdk/ndk/28.2.13676358`; set `ANDROID_NDK_HOME` to use
  another. The script builds on macOS (it uses the NDK's `darwin-x86_64`
  toolchain).
- Xcode, for the iOS libraries.
- uniffi-bindgen-dart 0.1.3 is installed by the script on first use, into
  `~/.local/share/zeconnect-tools` (`cargo install`, needs network once);
  `UNIFFI_BINDGEN_DART` names another copy.

The Dart binding is generated from the Rust sources and is not committed.
With a zeconnect checkout at `$ZC`:

```sh
# Dart binding, into this package (lib/src/ffi), plus the host library
$ZC/ffi/tools/build-native.sh package

# Android jniLibs and iOS static libraries, into your wallet app
APP_DIR=/path/to/wallet BINDING_DIR=$ZC/dart/zeconnect_wallet/lib/src/ffi \
  $ZC/ffi/tools/build-native.sh all
```

The second command ends with `check`, which refuses a binding or library
built from other sources than the checkout. Your app links this package's
binding; it does not get a `lib/src/ffi` of its own.

Release builds: prefix both commands with `PROFILE=release`, which builds
without the dev-relay feature (the core accepting `http://` relays) and
refuses `DEV_RELAY=1`. In a build that is not a debug build,
`loadZeconnectLibrary` throws `StateError` when the library reports
dev-relay or debug assertions (`buildInfo()`).

iOS: link the static library into Runner. Dart finds its functions by name
at run time and nothing in Runner calls them, so a release link must keep
them. In `ios/Flutter/Debug.xcconfig` add

```
OTHER_LDFLAGS = $(inherited) -force_load $(PROJECT_DIR)/rust/$(PLATFORM_NAME)/libzeconnect_ffi.a
```

and in `ios/Flutter/Release.xcconfig`, and `ios/Flutter/Profile.xcconfig`
if your app has one (a new Flutter app's Profile configuration is based on
Release.xcconfig):

```
OTHER_LDFLAGS = $(inherited) -force_load $(PROJECT_DIR)/rust/$(PLATFORM_NAME)/libzeconnect_ffi.a
DEAD_CODE_STRIPPING = NO
STRIP_STYLE = non-global
```

Both lines are needed. Without `DEAD_CODE_STRIPPING = NO` the release link
drops every zeconnect function, `-force_load` notwithstanding. Without
`STRIP_STYLE = non-global`, `flutter build ios` still keeps them, but the
archive that `flutter build ipa` makes strips their names, and
`loadZeconnectLibrary` then finds nothing. Check the archive:

```sh
flutter build ipa
nm -gU build/ios/archive/Runner.xcarchive/Products/Applications/Runner.app/Runner | grep -c uniffi_zeconnect_ffi
```

must not print 0.

Android needs nothing more: the libraries are in
`android/app/src/main/jniLibs/<abi>/` for arm64-v8a, armeabi-v7a, x86_64
and x86. `ANDROID_ABIS="arm64-v8a x86_64"` builds fewer; a device whose ABI
is missing fails in `loadZeconnectLibrary` (catch it and leave the feature
off).

macOS, Windows, Linux: no library is built for a desktop app. `host` builds
`ffi/target/<profile>/libzeconnect_ffi.dylib` for the build machine, which
`flutter test` uses. A desktop app bundles a library itself and passes its
path as `hostLibraryPath`; without one, `loadZeconnectLibrary` throws
`StateError`, so a wallet that also ships on desktop calls it only on iOS
and Android, or catches the error and leaves the feature off.

## 2. Add the package

```yaml
dependencies:
  zeconnect_wallet:
    path: /path/to/zeconnect/dart/zeconnect_wallet
```

## 3. Load the library once, at startup

```dart
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

void main() {
  loadZeconnectLibrary();
  runApp(const MyWallet());
}
```

On iOS and Android this finds the library linked above. Under `flutter
test` pass the host library: `loadZeconnectLibrary(hostLibraryPath:
'$ZC/ffi/target/debug/libzeconnect_ffi.dylib')`, or
`--dart-define=ZECONNECT_LIBRARY=<that path>`.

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
  final _s = const FlutterSecureStorage();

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
any store with an atomic single-key write works.)

## 5. Create and open a connector

One connector holds one pairing. For several paired apps, use one
connector per app, each with its own store key.

```dart
final connector = WalletConnector(
  wallet: const WalletHello(
    walletName: 'My Wallet',
    network: Network.main,
    multiRecipient: true, // you pay every payee of a request in one transaction
    nu63: true,           // you pay Orchard receivers into Ironwood (ZIP 326)
    queries: true,        // you answer status queries (section 8)
    maxPayments: 0,       // most payees you sign in one transaction; 0 = no limit
    swaps: false,         // you run USDC swaps for the app (docs/SWAP.md)
    handoffReturn: false, // you return to the app by its link (section 2.2)
  ),
  store: SecureWalletStore('zeconnect.app1'),
  requestStatus: myRequestStatus, // required when queries is true
  txStatus: myTxStatus,           // required when queries is true
);

final opened = await connector.open();
if (opened is Refused) {
  // The store failed or holds a blob this version cannot read. The
  // connector refuses everything else and leaves the store as it is. To
  // start over, delete the entry through your store and create a new one.
}
connector.start(); // polls the mailbox every 2 s; stop() / dispose() end it
```

`network`: `Network.main`, `Network.test`, or `Network.regtest` for a local
development chain (CONNECT §6.1). Regtest addresses are checked against
regtest's own encodings (`zregtestsapling…`, `uregtest…`). An app refuses a
regtest wallet in its release builds; do not offer regtest in yours.

`maxPayments`: when your signer limits one transaction (an offline or
hardware signer with an output or request-size cap), set the largest number
of payees you can pay in one transaction, at least 2 and only with
`multiRecipient`. The app then splits a settle-up into several requests of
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

Nothing is written to the store before `confirm()`.

### Same-device handoff

With a `ZeconnectSession`, use `SessionHandoff` (see Same-device handoff
above). Driving a connector directly, take offers and wakes from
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
When it is set, show `connector.app!.appName` and the return target (iOS:
the host of `connector.app!.returnLink`; Android: the launching package's
label, `ZeconnectHandoff.instance.appLabel(package)`) with Approve and Reject, and no code. Show the time left on the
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
`payments` (address, `amountZat` and `label` for every payee, already
checked by the core: shielded receivers only, your network, within the
app's declared limit, a clean label of at most 96 bytes). A `label` is the
app's name for the payee and is not verified: show it beside the address,
never instead of it.

Each pairing names the app's mailbox route in the offer: the directory
URL, an Oblivious HTTP relay, and the hash of the directory gateway's key
configuration (CONNECT §2, §3.1). The wallet fetches the key configuration
once from `{relay}/.well-known/ohttp-gateway`, uses it only when its hash
is the offer's, and POSTs every mailbox operation, sealed, to the Oblivious
HTTP relay. Give the connector an `httpClient` that sends over the
wallet's own anonymising route if it has one: the key fetch goes to the
directory from the wallet's address. In development, an app pointing at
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

Write down that a request is being signed, durably, before anything
irreversible happens, and write each answer before you send it. A process
that dies between signing and answering then finds the request still in
`connector.requests` on restart (it stays there until answered) together
with your record, and answers from the record: `BuiltUnsent` (with the
txid if you stored it) for one marked as signing, never the approval
screen again, since the transaction may already be on the network.

```dart
// on start, after open(): answer what was decided before a restart
for (final r in connector.requests) {
  final rec = await myRecords.read(r.requestId);
  if (rec == null) continue; // never decided: show it
  await connector.answer(r.requestId, rec.signing ? BuiltUnsent(txid: rec.txid, reason: 'interrupted') : rec.answer);
}

for (final r in connector.requests) {
  final decision = await showApproval(r.payments);
  if (!decision.approved) {
    await myRecords.write(r.requestId, const Declined());
    await connector.answer(r.requestId, const Declined());
    continue;
  }
  await myRecords.markSigning(r.requestId); // durable, before signing
  final built = await myWallet.buildAndSign(r.payments);
  if (!built.ok) {
    // stopped before any transaction was signed
    await connector.answer(r.requestId, NotBuilt(built.error));
    continue;
  }
  final sent = await myWallet.broadcast(built.tx);
  await connector.answer(
    r.requestId,
    sent.ok
        ? Broadcast(built.txid)
        : BuiltUnsent(txid: built.txid, reason: sent.error),
  );
}
```

| Answer | Use when | The app |
|---|---|---|
| `Broadcast(txid)` | the transaction was handed to the network | records it as sent |
| `Declined([reason])` | the person said no; nothing was built | may ask again |
| `NotBuilt(reason)` | refused before any transaction was signed | may ask again |
| `BuiltUnsent({txid, reason})` | signed, and not known to have reached the network | holds it: neither paid nor retried |

**In doubt, answer `BuiltUnsent`.** A broadcast that errored, timed out or
was interrupted may still land; answering `NotBuilt` for it lets the app
pay the same debt twice. Pass the txid whenever you have it; without it the
app has nothing to look for in your history.

`Broadcast` takes the 32-byte transaction id **in explorer byte order**:
the bytes whose hex a block explorer shows (CONNECT §6.3). librustzcash's
`TxId` holds the other order; send `txid.as_ref()` reversed, or hex-decode
`TxId::to_string()`. Each request is answered once; a second answer is
`Refused`. Keep your record of every request you signed a transaction for:
the app may ask about it later (section 8).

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
Future<RequestReport> myRequestStatus(Uint8List requestId) async {
  final rec = await myWallet.recordForRequest(requestId); // what you stored when you answered
  if (rec == null) return const RequestReport(RequestState.unknown);
  if (!rec.signed) {
    return RequestReport(rec.declined ? RequestState.declined : RequestState.notBuilt);
  }
  final tx = await myWallet.findTx(rec.txid); // throws if the history cannot be read
  if (tx == null) return RequestReport(RequestState.builtUnsent, txid: rec.txid);
  if (tx.minedHeight > 0) {
    return RequestReport(RequestState.mined, txid: rec.txid, height: tx.minedHeight);
  }
  if (tx.expired) return RequestReport(RequestState.expired, txid: rec.txid);
  return RequestReport(RequestState.broadcast, txid: rec.txid);
}

Future<List<TxReport>> myTxStatus(List<Uint8List> txids) async {
  if (!await myWallet.fullyScanned()) return [for (final _ in txids) TxReport.unread];
  final out = <TxReport>[];
  for (final id in txids) {
    final tx = await myWallet.findTx(id);
    if (tx == null) {
      out.add(const TxReport(TxState.absent));
      continue;
    }
    final received = tx.balanceChange > 0 ? tx.balanceChange : 0;
    out.add(tx.minedHeight > 0
        ? TxReport(TxState.mined, height: tx.minedHeight, receivedZat: received)
        : TxReport(tx.expired ? TxState.expired : TxState.waiting, receivedZat: received));
  }
  return out;
}
```

**In doubt, answer `builtUnsent` and `unread`.** Those two are the answers
that cannot make the app pay twice:

| Query | Answer | Only when |
|---|---|---|
| request | `declined`, `notBuilt` | you know no signed transaction for it exists |
| request | `unknown` | you hold no record and never received it; the core refuses `unknown` for a request this session received, and afterwards refuses that request if it arrives |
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
await connector.revoke(); // sends Revoke and deletes the session here
```

When the app revokes, the next poll sets `phase` to `WalletPhase.idle`,
`ended` to `SessionEnd.byApp`, clears the queue and deletes the store
entry. Rekeys (§5.3) are answered and started automatically, and an offer
of yours that goes 14 days unaccepted is sent again with the same key. When
your accept of the app's offer never reached it, the app's re-sent offer
draws a copy of the accept, and the session carries on.

## Testing your wallet

`package:zeconnect_wallet/testing.dart` plays the app: `TestApp` pairs over
a real mailbox (`startTestMailbox`, the `zeconnect-mailbox` and
`zeconnect-ohttp-relay` binaries from `$ZC/mailbox`) and sends requests and queries through the same core, so
your tests import nothing from `src/`:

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
    const payee = 'ztestsapling1qszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqg5u7gee';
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

The Android and iOS code builds into [`example/`](example):

```sh
(cd example && flutter build apk --debug)
(cd example/android && ./gradlew :zeconnect_wallet:testDebugUnitTest)
(cd example && flutter build ios --simulator --no-codesign)
```
