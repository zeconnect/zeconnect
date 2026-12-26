// SessionHandoff over the real core and the real mailbox, with the platform
// channel mocked: the §2.2 turns on Android and on iOS, a wake or return
// that cannot be delivered, and which refusals reach the connect screen.
import 'dart:io' show HttpOverrides;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart' show PaymentSpec;
import 'package:zeconnect_wallet/src/handoff_channel.dart' show handoffChannelName, launcherName;
import 'package:zeconnect_wallet/testing.dart' show TestApp, TestMailbox;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'support.dart';

const port = int.fromEnvironment('ZECONNECT_HANDOFF_TEST_PORT', defaultValue: 18793);
const prefix = 'https://wallet.example/zeconnect/pair';
const returnLink = 'https://app.example/zeconnect/return';
const appPackage = 'org.example.app';
const channel = MethodChannel(handoffChannelName);

int wallClock() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

TestDefaultBinaryMessenger get messenger => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

Future<void> native(String method, Object? args) => messenger.handlePlatformMessage(
    handoffChannelName, const StandardMethodCodec().encodeMethodCall(MethodCall(method, args)), (_) {});

class Secrets implements SecretStrings {
  final m = <String, String>{};
  @override
  Future<String?> read(String key) async => m[key];
  @override
  Future<void> write(String key, String value) async => m[key] = value;
  @override
  Future<void> delete(String key) async => m.remove(key);
}

const hello = WalletHello(
    walletName: 'Kit Wallet',
    network: Network.test,
    multiRecipient: true,
    nu63: true,
    queries: false,
    maxPayments: 0,
    swaps: false,
    handoffReturn: true);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  // The binding answers every HttpClient request 400; the mailbox is real.
  HttpOverrides.global = null;
  late TestMailbox server;
  late List<MethodCall> calls;

  /// What the platform answers each call: whether an app took the return
  /// or wake, the launching app's label.
  late bool delivered;

  setUpAll(() async {
    loadHostLibrary();
    server = await startMailbox(port);
  });
  tearDownAll(() => server.kill());

  setUp(() {
    calls = [];
    delivered = true;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return switch (call.method) {
        'appLabel' => 'Example App',
        'ready' => null,
        _ => delivered,
      };
    });
  });
  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    debugDefaultTargetPlatformOverride = null;
  });

  TestApp newApp() => TestApp(server.route, wallClock,
      hello: const AppHello(appName: 'Test App', maxZat: 2100000000000000, returnLink: returnLink));

  Future<void> until(bool Function() done) async {
    for (var i = 0; i < 200 && !done(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    expect(done(), isTrue);
  }

  Future<void> acceptMsg1(TestApp app) async {
    for (var i = 0; i < 100 && !await app.acceptMsg1(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
  }

  List<Object?> argsOf(String method) => [for (final c in calls) if (c.method == method) c.arguments];

  test('Android: offer, wake to the launching package, wake back, approval, return', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    final z = ZeconnectSession(hello: () => hello, secrets: Secrets());
    final h = SessionHandoff(z, handoff: ZeconnectHandoff(channel: channel));
    final events = <HandoffEvent>[];
    h.events.listen(events.add);
    await Future<void>.delayed(Duration.zero);
    expect(calls.map((c) => c.method), ['ready']);

    final app = newApp();
    await native('onPair', {'extra': await app.offer(), 'from': appPackage});
    await until(() => events.isNotEmpty);
    final offer = events.single as HandoffOffer;
    expect(offer.launchedFrom, appPackage);
    expect(await h.pair(offer), isA<Done<String>>());
    await until(() => argsOf('returnTo').isNotEmpty);
    expect(argsOf('returnTo'), [
      {'package': appPackage, 'text': wakeText}
    ]);

    await acceptMsg1(app);
    await native('onPair', {'extra': wakeText, 'from': appPackage});
    await until(() => z.connector!.phase == WalletPhase.confirming);
    expect(z.connector!.handoff, isTrue);
    expect(await h.returnTarget(), 'Example App (org.example.app)');
    expect(events.last, isA<WakeReceived>(), reason: 'the wake moved the pairing on');

    final o = await h.confirm('acct-1');
    final ret = (o as Done<HandoffReturn?>).value!;
    expect(argsOf('returnTo').last, {'package': appPackage, 'text': ret.retText});
    expect(app.confirmReturnText(ret.retText), isTrue);
    expect(z.account, 'acct-1');
    expect(z.connector!.phase, WalletPhase.paired);

    // A wake while paired reads the mailbox and reaches no screen. Polling
    // is stopped, so only the wake reads the request.
    z.connector!.stop();
    final before = events.length;
    final r = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
    await native('onPair', {'extra': wakeText, 'from': null});
    await until(() => z.connector!.requests.isNotEmpty);
    expect(z.connector!.requests.single.requestIdHex, hexOf(r));
    expect(events.length, before);

    await h.dispose();
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('iOS: offer link, wake by the return link, wake link back, approval, return link', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    final z = ZeconnectSession(hello: () => hello, secrets: Secrets());
    final handoff = ZeconnectHandoff(channel: channel);
    final h = SessionHandoff(z, handoff: handoff);
    final events = <HandoffEvent>[];
    h.events.listen(events.add);

    final app = newApp();
    expect(handoff.receiveLink('$prefix#${await app.offer()}', linkPrefix: prefix), isTrue);
    await until(() => events.isNotEmpty);
    expect(await h.pair(events.single as HandoffOffer), isA<Done<String>>());
    await until(() => argsOf('openUniversalLink').isNotEmpty);
    expect(argsOf('openUniversalLink'), [
      {'url': '$returnLink#$wakeText'}
    ]);

    await acceptMsg1(app);
    expect(handoff.receiveLink('$prefix#$wakeText', linkPrefix: prefix), isTrue);
    await until(() => z.connector!.phase == WalletPhase.confirming);
    expect(await h.returnTarget(), 'app.example');

    final ret = ((await h.confirm('acct-1')) as Done<HandoffReturn?>).value!;
    final opened = (argsOf('openUniversalLink').last as Map)['url'] as String;
    expect(opened, ret.link);
    expect(app.confirmReturnLink(opened), isTrue);
    expect(calls.where((c) => c.method != 'openUniversalLink'), isEmpty);

    await h.dispose();
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a wake that reaches no app drops the pairing and says so', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    delivered = false;
    final z = ZeconnectSession(hello: () => hello, secrets: Secrets());
    final h = SessionHandoff(z, handoff: ZeconnectHandoff(channel: channel));
    final events = <HandoffEvent>[];
    h.events.listen(events.add);
    final app = newApp();
    await native('onPair', {'extra': await app.offer(), 'from': appPackage});
    await until(() => events.isNotEmpty);
    expect(await h.pair(events.single as HandoffOffer), isA<Done<String>>());
    await until(() => events.length == 2);
    expect((events.last as HandoffRefusal).reason, const HandoffUndelivered().reason);
    expect((events.last as HandoffRefusal).cause, isA<HandoffUndelivered>());
    expect(z.connector!.phase, WalletPhase.idle);
    await h.dispose();
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a return that reaches no app removes the pairing', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    final z = ZeconnectSession(hello: () => hello, secrets: Secrets());
    final h = SessionHandoff(z, handoff: ZeconnectHandoff(channel: channel));
    final events = <HandoffEvent>[];
    h.events.listen(events.add);
    final app = newApp();
    await native('onPair', {'extra': await app.offer(), 'from': appPackage});
    await until(() => events.isNotEmpty);
    await h.pair(events.single as HandoffOffer);
    await until(() => argsOf('returnTo').isNotEmpty);
    await acceptMsg1(app);
    await native('onPair', {'extra': wakeText, 'from': appPackage});
    await until(() => z.connector!.phase == WalletPhase.confirming);

    delivered = false;
    final o = await h.confirm('acct-1');
    expect((o as Refused<HandoffReturn?>).cause, isA<HandoffUndelivered>());
    expect(z.connector!.phase, WalletPhase.idle);
    expect(z.account, isNull);
    await h.dispose();
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a refused handoff reaches the screen only while nothing is paired or pairing', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    final z = ZeconnectSession(hello: () => hello, secrets: Secrets());
    final h = SessionHandoff(z, handoff: ZeconnectHandoff(channel: channel));
    final events = <HandoffEvent>[];
    h.events.listen(events.add);

    await native('onPair', {'extra': 'not an offer', 'from': appPackage});
    await until(() => events.length == 1);
    expect(events.single, isA<HandoffRefusal>(), reason: 'nothing open: shown');
    expect((events.single as HandoffRefusal).cause, isNull, reason: 'a refused offer, not an undelivered wake');

    await z.ensureOpen();
    await native('onPair', {'extra': 'not an offer', 'from': appPackage});
    await until(() => events.length == 2);
    expect(events.last, isA<HandoffRefusal>(), reason: 'open and idle: shown');

    final app = newApp();
    expect(await z.pair(await app.offer()), isA<Done<String>>());
    expect(z.connector!.phase, WalletPhase.handshaking);
    await native('onPair', {'extra': 'not an offer', 'from': appPackage});
    await native('onPair', {'extra': null, 'from': null});
    await Future<void>.delayed(const Duration(milliseconds: 200));
    expect(events.length, 2, reason: 'pairing in progress: dropped');

    // An offer is always passed on: the screen refuses a second one (§2.2).
    await native('onPair', {'extra': await newApp().offer(), 'from': appPackage});
    await until(() => events.length == 3);
    expect(events.last, isA<HandoffOffer>());
    await h.dispose();
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('§2.2 Android names the launcher by label and package', () {
    expect(launcherName('Example App', appPackage), 'Example App (org.example.app)');
    // a label chosen to look like another app still shows the package
    expect(launcherName('Vizor', 'com.evil.app'), 'Vizor (com.evil.app)');
    expect(launcherName(null, appPackage), appPackage);
    expect(launcherName('  ', appPackage), appPackage);
    expect(launcherName(appPackage, appPackage), appPackage);
    // a line break cannot push the package out of sight, a direction
    // override cannot reorder it, and an invisible label is no label
    expect(launcherName('Example\nApp', appPackage), 'Example App (org.example.app)');
    expect(launcherName('Vizor\u202E', 'com.evil.app'), 'Vizor (com.evil.app)');
    expect(launcherName('\u200B\u2066', appPackage), appPackage);
    // the only brackets are the package's, whatever brackets the label holds
    for (final label in [
      'Splitz (fyi.splitz.app)',
      'Splitz \uFF08fyi.splitz.app\uFF09',
      'Splitz [fyi.splitz.app]',
      'Splitz \u2768fyi.splitz.app\u2769',
      'Splitz (fyi.splitz.app)\u2800\u3164\u00A0\u2003',
    ]) {
      expect(launcherName(label, 'com.evil'), 'Splitz fyi.splitz.app (com.evil)', reason: label);
    }
    // nothing drawn, or only marks with no letter, is no label
    for (final blank in ['\u2800', '\u3164\u3164', '\u115F\u1160', '\uFFA0', '\u034F', '\uFE0F', '\u0301', '\uE000', '()', '\u{E0041}']) {
      expect(launcherName(blank, 'com.evil'), 'com.evil', reason: blank.runes.map((r) => r.toRadixString(16)).join(' '));
    }
    expect(launcherName('Vizor${'\u3164' * 200}x', 'com.evil'), 'Vizor x (com.evil)');
    // honest labels of any script stay whole
    for (final label in ['Zcash Wallet 2.0', '\u0917\u094D\u0930\u093E\u0939\u0915', '\uD55C\uAD6D \uC9C0\uAC11', '\u0645\u062D\u0641\u0638\u0629', 'Caf\u0065\u0301', '\u{1F4B8} Pay', 'A&B: pay!']) {
      expect(launcherName(label, 'org.example'), '$label (org.example)');
    }
  });
}
