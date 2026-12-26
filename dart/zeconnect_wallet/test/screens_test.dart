// The screens over a real ZeconnectSession, the real core and the real
// mailbox; the app side is played by TestApp through the same binding. The
// wallet's own hooks are the Wallet below.
//
// Real I/O runs in tester.runAsync; what the wallet's session does in the
// test zone runs on tester.pump, so every wait below alternates the two.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/semantics.dart' show debugSemanticsDisableAnimations;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/handoff_channel.dart' show handoffChannelName;
import 'package:zeconnect_wallet/src/ui/consent_button.dart';
import 'package:zeconnect_wallet/testing.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'session_test.dart' show Ledger, Secrets, clockSkew, explorer, hello;
import 'support.dart';

const port = int.fromEnvironment('ZECONNECT_SCREENS_TEST_PORT', defaultValue: 18799);
const returnLink = 'https://app.example/zeconnect/return';
const linkPrefix = 'https://wallet.example/zeconnect/pair';
const channel = MethodChannel(handoffChannelName);

TestDefaultBinaryMessenger get messenger => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
const deposit = SwapDeposit(provider: 'provider-one', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe');
const usdc = SwapPaymentSpec(
    zat: 718453, asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2', label: 'Ana', expires: 0);

/// A store whose deletes can be refused, as a locked one refuses them.
class LockedSecrets extends Secrets {
  bool failDelete = false;
  @override
  Future<void> delete(String key) async {
    if (failDelete) throw StateError('store locked');
    return super.delete(key);
  }
}

/// A store whose writes wait while [gate] is set, as a slow one's do.
class SlowSecrets extends Secrets {
  Completer<void>? gate;
  int waiting = 0;
  @override
  Future<void> write(String key, String value) async {
    if (gate case final g?) {
      waiting++;
      await g.future;
    }
    return super.write(key, value);
  }
}

int wallClock() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

/// The wallet's side: a proposal with a fixed fee and a send that records
/// what it paid.
class Wallet extends ZeconnectWalletUi {
  String? account = 'acct-1';

  /// Thrown from the prepare hooks when set.
  Object? cannot;
  SendResult sendResult = (end: SendEnd.broadcast, txid: explorer, reason: '');
  DateTime? quoteExpiresAt;

  /// When set, each quote expires this long after the review asks for it,
  /// and [quotedUntil] says when.
  Duration? quoteLife;
  DateTime? quotedUntil;
  final sends = <String>[];
  int released = 0;
  int prepared = 0;

  /// Hold the proposal, or the send, until completed.
  Completer<void>? prepareGate;
  Completer<void>? sendGate;

  @override
  String? get accountId => account;

  @override
  Future<PreparedPayment> preparePayment(IncomingRequest r, String account) async {
    prepared++;
    await prepareGate?.future;
    if (cannot case final c?) throw c;
    return PreparedPayment(
      feeZat: 10000,
      totalZat: 11000,
      send: () async {
        await sendGate?.future;
        sends.add(r.requestIdHex);
        return sendResult;
      },
      release: () async => released++,
    );
  }

  @override
  Future<PreparedSwap> prepareSwap(IncomingSwapRequest r, String account) async {
    prepared++;
    await prepareGate?.future;
    if (cannot case final c?) throw c;
    if (quoteLife case final life?) quotedUntil = DateTime.now().add(life);
    return PreparedSwap(
      deposit: deposit,
      providerName: 'Provider One',
      assetName: 'USDC on Base',
      quotedReceive: '7.18 USDC, at least 7.10 USDC',
      feeZat: 15000,
      totalZat: 733453,
      expiresAt: quotedUntil ?? quoteExpiresAt,
      send: () async {
        sends.add(r.requestIdHex);
        return sendResult;
      },
      release: () async => released++,
    );
  }
}

/// The platform side of §2.1 and §2.2, as the package's Android and iOS
/// code answer it: each call Dart made, whether an app took a wake or
/// return, and the launching app's label.
class Platform {
  final calls = <MethodCall>[];
  bool Function(MethodCall c) delivers = (_) => true;

  void install() => messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return switch (call.method) {
          'appLabel' => (call.arguments as Map)['package'] == 'org.example.app' ? 'Example App' : null,
          'ready' => null,
          _ => delivers(call),
        };
      });

  /// The wakes and returns delivered or tried: (method, arguments).
  List<(String, Map<Object?, Object?>)> get sent => [
        for (final c in calls)
          if (c.method == 'returnTo' || c.method == 'openUniversalLink') (c.method, c.arguments as Map)
      ];
}

/// The Android side handing Dart an intent's extra, as ZeconnectWalletPlugin.kt does.
Future<void> intent(Object? extra, String? from) => messenger.handlePlatformMessage(handoffChannelName,
    const StandardMethodCodec().encodeMethodCall(MethodCall('onPair', {'extra': extra, 'from': from})), (_) {});

/// Opens Connect an app on the first frame, as a wallet's Settings button does.
class OpenConnect extends StatefulWidget {
  const OpenConnect({super.key});
  @override
  State<OpenConnect> createState() => _OpenConnectState();
}

class _OpenConnectState extends State<OpenConnect> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => ZeconnectRequestSurfacer.openConnect(context));
  }

  @override
  Widget build(BuildContext context) => const SizedBox();
}

void main() {
  late TestMailbox server;
  late Platform platform;
  late ZeconnectHandoff handoff;

  setUpAll(() async {
    loadHostLibrary();
    server = await startMailbox(port);
  });
  tearDownAll(() => server.kill());
  setUp(() {
    platform = Platform()..install();
    handoff = ZeconnectHandoff(channel: channel);
  });
  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    debugDefaultTargetPlatformOverride = null;
  });

  Future<void>? inflight;

  /// Starts a poll of [z] in the test zone unless one is running.
  void pollNow(ZeconnectSession z) {
    final c = z.connector;
    if (inflight != null || c == null) return;
    inflight = c.poll().whenComplete(() => inflight = null);
  }

  /// Until [done]: [step] (the app's side) in real time, a poll of [z],
  /// and a frame.
  Future<void> drive(WidgetTester t, bool Function() done,
      {Future<void> Function()? step, ZeconnectSession? poll, int tries = 400}) async {
    for (var i = 0; i < tries && !done(); i++) {
      if (step != null) await t.runAsync(step);
      if (poll != null) pollNow(poll);
      await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
      await t.pump();
    }
    expect(done(), isTrue);
    await t.pump();
  }

  /// The next event the app reads, or null when none arrives in [tries]
  /// rounds.
  Future<Event?> appEvent(WidgetTester t, TestApp app, {int tries = 400}) async {
    Event? ev;
    for (var i = 0; i < tries && ev == null; i++) {
      ev = await t.runAsync<Event?>(() => app.nextEvent(tries: 1));
      await t.pump();
    }
    return ev;
  }

  /// The wallet's app over [z], with Connect an app open unless [connect]
  /// is false.
  Widget host(ZeconnectSession z, Wallet ui, {bool connect = true, bool Function()? canSurface}) {
    final nav = GlobalKey<NavigatorState>();
    return MaterialApp(
      navigatorKey: nav,
      builder: (context, child) => ZeconnectRequestSurfacer(
          session: z, ui: ui, navigatorKey: nav, canSurface: canSurface, handoff: handoff, child: child!),
      home: connect ? const OpenConnect() : const Text('wallet home'),
    );
  }

  /// A session for one test, on a screen tall enough that every row of a
  /// review is built.
  ZeconnectSession newSession(WidgetTester t, [Secrets? s]) {
    t.view.physicalSize = const Size(1000, 4000);
    t.view.devicePixelRatio = 1;
    addTearDown(t.view.reset);
    HttpOverrides.global = null;
    inflight = null;
    return ZeconnectSession(hello: hello, secrets: s ?? Secrets(), ledger: Ledger(), clock: () => wallClock() + clockSkew);
  }

  /// Ends the test's session: the tree first, so no screen outlives it.
  Future<void> end(WidgetTester t, ZeconnectSession z, TestApp app) async {
    await t.pumpWidget(const SizedBox());
    await drive(t, () => inflight == null);
    z.dispose();
    app.close();
    // Requests still out end with the closed client; their timeouts with them.
    for (var i = 0; i < 20; i++) {
      await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
      await t.pump();
    }
  }

  bool live(WidgetTester t, Key k) => t.widget<FilledButton>(find.byKey(k)).onPressed != null;

  /// Taps the consent button keyed [k] once it takes taps.
  Future<void> consent(WidgetTester t, Key k) async {
    for (var i = 0; i < 60 && !live(t, k); i++) {
      await t.pump(const Duration(milliseconds: 50));
    }
    expect(live(t, k), isTrue);
    await t.tap(find.byKey(k));
  }

  /// Frames for [ms] of the test's time.
  Future<void> frames(WidgetTester t, int ms) async {
    for (var i = 0; i < ms; i += 20) {
      await t.pump(const Duration(milliseconds: 20));
    }
  }

  /// Pairs by pasting the app's code; stops at the code comparison.
  Future<TestApp> toCode(WidgetTester t, ZeconnectSession z, Wallet ui, {bool Function()? canSurface}) async {
    final app = TestApp(server.route, wallClock);
    final offer = (await t.runAsync(() => app.offer()))!;
    await t.pumpWidget(host(z, ui, canSurface: canSurface));
    await drive(t, () => z.connector != null);
    expect(find.byKey(ZeconnectKeys.offerField), findsOneWidget);
    await t.enterText(find.byKey(ZeconnectKeys.offerField), offer);
    await t.tap(find.byKey(ZeconnectKeys.pasteConnect));
    var accepted = false;
    await drive(t, () => z.connector!.phase == WalletPhase.confirming,
        step: () async => accepted = accepted || await app.acceptMsg1(), poll: z);
    await t.pump();
    return app;
  }

  /// Pairs by code and confirms.
  Future<TestApp> paired(WidgetTester t, ZeconnectSession z, Wallet ui, {bool Function()? canSurface}) async {
    final app = await toCode(t, z, ui, canSurface: canSurface);
    await consent(t, ZeconnectKeys.confirm);
    await drive(t, () => z.connector!.phase == WalletPhase.paired);
    // The first frame of the pairing is sent before Disconnect acts.
    await drive(t, () {
      final b = find.byKey(ZeconnectKeys.disconnect).evaluate();
      return b.isNotEmpty && (b.single.widget as OutlinedButton).onPressed != null;
    });
    expect(find.byKey(ZeconnectKeys.paired), findsOneWidget);
    return app;
  }

  Future<Uint8List> request(WidgetTester t, TestApp app, List<PaymentSpec> payments) async =>
      (await t.runAsync(() => app.request(payments)))!;

  /// Back from the review: Connect an app under it has a Back button too.
  Future<void> back(WidgetTester t) async {
    await t.tap(find.descendant(of: find.byType(ZeconnectPaymentReview), matching: find.byType(BackButton)));
    await t.pump();
  }

  /// The text of the widget keyed [k], or of the one text inside it.
  String textOf(WidgetTester t, Key k) {
    final at = find.byKey(k);
    final w = t.widget(at);
    return switch (w) {
      Text(:final data) => data!,
      SelectableText(:final data) => data!,
      _ => t.widget<Text>(find.descendant(of: at, matching: find.byType(Text))).data!,
    };
  }

  group('a tap aimed at what the screen showed before', () {
    for (final phone in [const Size(390, 844), const Size(412, 915), const Size(360, 640)]) {
      for (final swap in [false, true]) {
        testWidgets('${swap ? 'swap' : 'payment'}: no button until the ${swap ? 'quote' : 'fee'}, then both at once, side by side (${phone.width}x${phone.height})', (t) async {
          final s = LockedSecrets();
          final z = newSession(t, s);
          final ui = Wallet()..prepareGate = Completer<void>();
          final app = await paired(t, z, ui);
          t.view.physicalSize = phone;
          if (swap) {
            await t.runAsync(() => app.requestSwap(usdc));
          } else {
            await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
          }
          final declineKey = swap ? ZeconnectKeys.swapDecline : ZeconnectKeys.decline;
          final approveKey = swap ? ZeconnectKeys.swapApprove : ZeconnectKeys.approve;
          final review = find.byType(swap ? ZeconnectSwapReview : ZeconnectPaymentReview);
          final list = find.descendant(of: review, matching: find.byType(Scrollable)).first;
          Finder inReview(Type w) => find.descendant(of: review, matching: find.byType(w), skipOffstage: false);
          await drive(t, () => review.evaluate().isNotEmpty, poll: z);
          await frames(t, 1500);
          await t.scrollUntilVisible(find.byType(CircularProgressIndicator), 100, scrollable: list);
          expect(find.text(swap ? 'Getting a quote…' : 'Working out the fee…'), findsOneWidget);
          expect(inReview(FilledButton), findsNothing);
          expect(inReview(OutlinedButton), findsNothing);
          ui.prepareGate!.complete();
          ui.prepareGate = null;
          await drive(t, () => inReview(CircularProgressIndicator).evaluate().isEmpty);
          await t.scrollUntilVisible(find.byKey(approveKey), 100, scrollable: list);
          expect(find.byKey(declineKey), findsOneWidget);
          expect(live(t, approveKey), isFalse, reason: 'the wait starts when it appears');
          await frames(t, 1500);
          expect(live(t, approveKey), isTrue);

          // A decline that is not saved adds its notice above both: neither
          // is moved to where the other was, so a second tap declines.
          final was = t.getRect(find.byKey(declineKey));
          final approve = t.getRect(find.byKey(approveKey));
          expect(was.right, lessThan(approve.left));
          s.failWrite = (_) => true;
          await t.tapAt(was.center);
          await drive(t, () => find.byKey(ZeconnectKeys.answerFailed, skipOffstage: false).evaluate().isNotEmpty);
          s.failWrite = null;
          expect(find.byKey(ZeconnectKeys.answerFailed), findsOneWidget, reason: 'the notice is on screen');
          await t.scrollUntilVisible(find.byKey(declineKey), 100, scrollable: list);
          await frames(t, 1500);
          expect(live(t, approveKey), isTrue);
          final now = t.getRect(find.byKey(approveKey));
          expect(now.left, approve.left);
          expect(was.right, lessThan(now.left));
          await t.tap(find.byKey(declineKey));
          await drive(t, () => find.byKey(ZeconnectKeys.done).evaluate().isNotEmpty);
          expect(textOf(t, ZeconnectKeys.statusTitle), 'Declined');
          expect(ui.sends, isEmpty);
          expect(ui.released, 1);
          await end(t, z, app);
        });
      }

      testWidgets('where Cancel was, never confirms the codes (${phone.width}x${phone.height})', (t) async {
        final z = newSession(t);
        final app = TestApp(server.route, wallClock);
        final offer = (await t.runAsync(() => app.offer()))!;
        t.view.physicalSize = phone;
        await t.pumpWidget(host(z, Wallet()));
        await drive(t, () => z.connector != null);
        await t.enterText(find.byKey(ZeconnectKeys.offerField), offer);
        await t.tap(find.byKey(ZeconnectKeys.pasteConnect));
        await drive(t, () => find.byKey(ZeconnectKeys.cancel).evaluate().isNotEmpty);
        await frames(t, 1500);
        final was = t.getRect(find.byKey(ZeconnectKeys.cancel));
        var accepted = false;
        await drive(t, () => find.byKey(ZeconnectKeys.confirm).evaluate().isNotEmpty,
            step: () async => accepted = accepted || await app.acceptMsg1(), poll: z);
        final now = t.getRect(find.byKey(ZeconnectKeys.confirm));
        expect(now.overlaps(was), isTrue, reason: 'the two share a place, so only the wait keeps them apart');
        for (var ms = 0; ms < 700; ms += 100) {
          await t.tapAt(now.intersect(was).center);
          await t.pump(const Duration(milliseconds: 100));
        }
        await drive(t, () => inflight == null);
        expect(z.connector!.phase, WalletPhase.confirming);
        await consent(t, ZeconnectKeys.confirm);
        await drive(t, () => z.connector!.phase == WalletPhase.paired);
        await end(t, z, app);
      });
    }
  });

  group('ConsentButton', () {
    late int taps;
    late ValueNotifier<(Key, bool)> shown;
    const k = Key('a');
    setUp(() {
      taps = 0;
      shown = ValueNotifier((k, true));
    });
    Widget button() => Scaffold(
          body: ValueListenableBuilder(
            valueListenable: shown,
            builder: (_, v, _) =>
                ConsentButton(buttonKey: v.$1, onPressed: v.$2 ? () => taps++ : null, child: const Text('Approve')),
          ),
        );
    Future<void> tapAnyway(WidgetTester t, Key key) async {
      await t.tap(find.byKey(key), warnIfMissed: false);
      await t.pump();
    }

    testWidgets('takes a tap after the wait, and settles in pumpAndSettle', (t) async {
      await t.pumpWidget(MaterialApp(home: button()));
      await t.pump(const Duration(milliseconds: 780));
      await tapAnyway(t, k);
      expect(taps, 0);
      await t.pump(const Duration(milliseconds: 40));
      await tapAnyway(t, k);
      expect(taps, 1);
      shown.value = (k, false);
      await t.pump();
      shown.value = (k, true);
      await t.pump();
      await tapAnyway(t, k);
      expect(taps, 1, reason: 'live again, so it waits again');
      await t.pumpAndSettle();
      await tapAnyway(t, k);
      expect(taps, 2);
    });

    testWidgets('another action in its place waits again', (t) async {
      await t.pumpWidget(MaterialApp(home: button()));
      await t.pumpAndSettle();
      shown.value = (const Key('b'), true);
      await t.pump();
      await tapAnyway(t, const Key('b'));
      expect(taps, 0);
      await t.pumpAndSettle();
      await tapAnyway(t, const Key('b'));
      expect(taps, 1);
    });

    testWidgets('waits from the end of the opening transition, and again once uncovered', (t) async {
      final nav = GlobalKey<NavigatorState>();
      await t.pumpWidget(MaterialApp(navigatorKey: nav, home: const Text('home')));
      nav.currentState!.push(PageRouteBuilder<void>(
          transitionDuration: const Duration(seconds: 1), pageBuilder: (_, _, _) => button()));
      await t.pump();
      await t.pump(const Duration(milliseconds: 990));
      await t.pump(const Duration(milliseconds: 20));
      await t.pump(const Duration(milliseconds: 700));
      await tapAnyway(t, k);
      expect(taps, 0);
      await t.pumpAndSettle();
      nav.currentState!.push(DialogRoute<void>(context: nav.currentContext!, builder: (_) => const AlertDialog()));
      await t.pumpAndSettle();
      nav.currentState!.pop();
      await t.pump();
      expect(live(t, k), isFalse);
      await t.pumpAndSettle();
      await tapAnyway(t, k);
      expect(taps, 1);
    });

    testWidgets('waits again when the app comes back to the front', (t) async {
      await t.pumpWidget(MaterialApp(home: button()));
      await t.pumpAndSettle();
      expect(live(t, k), isTrue);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await t.pump();
      expect(live(t, k), isFalse);
      await t.pumpAndSettle();
      expect(live(t, k), isTrue);
    });

    testWidgets('reduced motion does not shorten the wait', (t) async {
      debugSemanticsDisableAnimations = true;
      addTearDown(() => debugSemanticsDisableAnimations = null);
      await t.pumpWidget(MaterialApp(home: button()));
      await t.pump(const Duration(milliseconds: 700));
      expect(live(t, k), isFalse);
      await t.pump(const Duration(milliseconds: 200));
      expect(live(t, k), isTrue);
    });
  });

  group('Connect an app', () {
    testWidgets('the code both sides show is compared, and confirming pairs with the account', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await toCode(t, z, ui);
      expect(textOf(t, ZeconnectKeys.code), app.code);
      expect(find.text('Test App shows this code:'), findsOneWidget);
      await consent(t, ZeconnectKeys.confirm);
      await drive(t, () => z.connector!.phase == WalletPhase.paired);
      expect(textOf(t, ZeconnectKeys.paired), 'Connected to Test App');
      expect(z.account, 'acct-1');
      await end(t, z, app);
    });

    testWidgets('the codes differ: the pairing is dropped and the app is told to forget it', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await toCode(t, z, ui);
      await t.tap(find.byKey(ZeconnectKeys.reject));
      await drive(t, () => z.connector!.phase == WalletPhase.idle);
      expect(await appEvent(t, app), isA<EventRevoked>());
      expect(z.account, isNull);
      expect(find.byKey(ZeconnectKeys.offerField), findsOneWidget);
      await end(t, z, app);
    });

    testWidgets('with no open account, confirming is refused and the codes stay up', (t) async {
      final z = newSession(t);
      final ui = Wallet()..account = null;
      final app = await toCode(t, z, ui);
      await consent(t, ZeconnectKeys.confirm);
      await t.pump();
      expect(textOf(t, ZeconnectKeys.error), 'Open an account first.');
      expect(z.connector!.phase, WalletPhase.confirming);
      ui.account = 'acct-2';
      await consent(t, ZeconnectKeys.confirm);
      await drive(t, () => z.connector!.phase == WalletPhase.paired);
      expect(z.account, 'acct-2');
      await end(t, z, app);
    });

    testWidgets('a code that is not an offer says so', (t) async {
      final z = newSession(t);
      await t.pumpWidget(host(z, Wallet()));
      await drive(t, () => z.connector != null);
      await t.enterText(find.byKey(ZeconnectKeys.offerField), 'zeconnect1:AAAA');
      await t.tap(find.byKey(ZeconnectKeys.pasteConnect));
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error), 'That is not an app connect code.');
      expect(z.connector!.phase, WalletPhase.idle);
      await t.pumpWidget(const SizedBox());
      z.dispose();
    });

    testWidgets('a refused handoff opens Connect an app, which says why', (t) async {
      final z = newSession(t);
      await t.pumpWidget(host(z, Wallet(), connect: false));
      await t.runAsync(() => intent(42, 'org.example.app'));
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error), 'The connect code is not text.');
      expect(find.byKey(ZeconnectKeys.offerField), findsOneWidget);
      await t.pumpWidget(const SizedBox());
      z.dispose();
    });

    testWidgets('a refused handoff over a pairing in progress is not shown', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await toCode(t, z, ui);
      await t.runAsync(() => intent(42, 'org.example.app'));
      for (var i = 0; i < 10; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump();
      }
      expect(find.byKey(ZeconnectKeys.error), findsNothing);
      expect(textOf(t, ZeconnectKeys.code), app.code);
      await end(t, z, app);
    });
  });

  testWidgets('a store that refuses Disconnect says so and leaves the screen usable', (t) async {
    final s = LockedSecrets();
    final z = newSession(t, s);
    final ui = Wallet();
    final app = await paired(t, z, ui);
    s.failDelete = true;
    await t.tap(find.byKey(ZeconnectKeys.disconnect));
    await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
    expect(textOf(t, ZeconnectKeys.error), 'That did not work. Try again.');
    s.failDelete = false;
    expect(find.byKey(ZeconnectKeys.offerField), findsOneWidget, reason: 'the session was revoked first');
    expect(t.widget<OutlinedButton>(find.byKey(ZeconnectKeys.pasteConnect)).onPressed, isNotNull);
    await end(t, z, app);
  });

  group('§2.2 approval without a code', () {
    /// An app whose hello names its return link.
    TestApp returningApp() => TestApp(server.route, wallClock,
        hello: const AppHello(appName: 'Test App', maxZat: 2100000000000000, returnLink: returnLink));

    /// Hands the app's offer over, by an intent from [package] (Android) or
    /// the wallet's link (iOS), with no screen open, and runs the turns to
    /// the approval screen: the app is woken, accepts message 1 and wakes
    /// the wallet (Android), or the person brings the wallet back (iOS).
    Future<TestApp> toApproval(WidgetTester t, ZeconnectSession z, Wallet ui, {bool ios = false}) async {
      final app = returningApp();
      final offer = (await t.runAsync(() => app.offer()))!;
      await t.pumpWidget(host(z, ui, connect: false));
      if (ios) {
        expect(handoff.receiveLink('$linkPrefix#$offer', linkPrefix: linkPrefix), isTrue);
      } else {
        await t.runAsync(() => intent(offer, 'org.example.app'));
      }
      await drive(t, () => platform.sent.isNotEmpty);
      final (method, args) = platform.sent.single;
      expect(method, ios ? 'openUniversalLink' : 'returnTo');
      expect(args, ios ? {'url': '$returnLink#zeconnect1w'} : {'package': 'org.example.app', 'text': 'zeconnect1w'});
      var accepted = false;
      await drive(t, () => accepted, step: () async => accepted = await app.acceptMsg1());
      if (ios) {
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      } else {
        await t.runAsync(() => intent('zeconnect1w', 'org.example.app'));
      }
      await drive(t, () => z.connector!.phase == WalletPhase.confirming);
      expect(z.connector!.handoff, isTrue);
      expect(app.handoff, isTrue);
      await drive(t, () => find.byKey(ZeconnectKeys.openedFrom).evaluate().isNotEmpty);
      // The opened screen's route finishes coming in (iOS slides it in from
      // the edge), so Approve is under the finger.
      await t.pump(const Duration(seconds: 1));
      return app;
    }

    testWidgets('Android: the launching app is named, the time left shown, and approving returns to it', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await toApproval(t, z, ui);
      expect(find.byKey(ZeconnectKeys.code), findsNothing);
      await drive(t, () => textOf(t, ZeconnectKeys.openedFrom).startsWith('Opened from Example App (org.example.app).'));
      expect(find.textContaining(RegExp(r'^Approve · [12]:\d\d$')), findsOneWidget);
      await consent(t, ZeconnectKeys.approve);
      await drive(t, () => z.connector!.phase == WalletPhase.paired && platform.sent.length == 2);
      final (method, args) = platform.sent.last;
      expect((method, args['package']), ('returnTo', 'org.example.app'));
      expect(app.confirmReturnText(args['text']! as String), isTrue);
      expect(z.account, 'acct-1');
      await end(t, z, app);
    });

    testWidgets('iOS: the return link host is shown as the app\'s claim, and approving opens the return link', (t) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      final z = newSession(t);
      final ui = Wallet();
      final app = await toApproval(t, z, ui, ios: true);
      await drive(t, () => textOf(t, ZeconnectKeys.openedFrom).contains('app.example'));
      expect(find.textContaining('Opened from'), findsNothing);
      expect(
          textOf(t, ZeconnectKeys.openedFrom),
          'This app says it is app.example. Kit Wallet cannot check that. Approve only if you just tapped Connect '
          'in that app. It can then ask Kit Wallet for payments; you approve each one.');
      await consent(t, ZeconnectKeys.approve);
      await drive(t, () => z.connector!.phase == WalletPhase.paired && platform.sent.length == 2);
      final (method, args) = platform.sent.last;
      expect(method, 'openUniversalLink');
      expect(app.confirmReturnLink(args['url']! as String), isTrue);
      expect(platform.calls.where((c) => c.method == 'returnTo' || c.method == 'appLabel'), isEmpty);
      await end(t, z, app);
      debugDefaultTargetPlatformOverride = null;
    });

    testWidgets('an offer with Connect an app open is taken by that screen; the app is woken once', (t) async {
      final z = newSession(t);
      final app = returningApp();
      final offer = (await t.runAsync(() => app.offer()))!;
      await t.pumpWidget(host(z, Wallet()));
      await drive(t, () => find.byKey(ZeconnectKeys.offerField).evaluate().isNotEmpty);
      await t.runAsync(() => intent(offer, 'org.example.app'));
      await drive(t, () => platform.sent.isNotEmpty);
      for (var i = 0; i < 20; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump();
      }
      expect(platform.sent, hasLength(1));
      expect(find.byType(ZeconnectConnectScreen), findsOneWidget, reason: 'the open screen took the offer');
      await end(t, z, app);
    });

    testWidgets('an offer waits while the wallet says nothing may open, and opens when it may', (t) async {
      final z = newSession(t);
      final app = returningApp();
      final offer = (await t.runAsync(() => app.offer()))!;
      var may = false;
      await t.pumpWidget(host(z, Wallet(), connect: false, canSurface: () => may));
      await t.runAsync(() => intent(offer, 'org.example.app'));
      for (var i = 0; i < 10; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump(const Duration(milliseconds: 200));
      }
      expect(find.byType(ZeconnectConnectScreen), findsNothing);
      expect(z.connector?.phase, isNot(WalletPhase.handshaking));
      expect(platform.sent, isEmpty);
      // Unlocked with nothing paired: no poll notifies, the wait re-asks.
      may = true;
      await t.pump(const Duration(seconds: 1));
      await drive(t, () => platform.sent.isNotEmpty);
      expect(find.byType(ZeconnectConnectScreen), findsOneWidget);
      expect(z.connector!.phase, WalletPhase.handshaking);
      await end(t, z, app);
    });

    for (final locked in [true, false]) {
      testWidgets('two offers handed over ${locked ? 'while nothing may open' : 'one after the other'}: '
          'neither pairs and the screen says why', (t) async {
        final z = newSession(t);
        final one = TestApp(server.route, wallClock,
            hello: const AppHello(appName: 'First App', maxZat: 2100000000000000, returnLink: returnLink));
        final two = TestApp(server.route, wallClock,
            hello: const AppHello(appName: 'Second App', maxZat: 2100000000000000, returnLink: returnLink));
        final o1 = (await t.runAsync(() => one.offer()))!;
        final o2 = (await t.runAsync(() => two.offer()))!;
        var may = !locked;
        await t.pumpWidget(host(z, Wallet(), connect: false, canSurface: () => may));
        await t.runAsync(() => intent(o1, 'org.example.one'));
        if (!locked) await drive(t, () => z.connector?.phase == WalletPhase.handshaking);
        await t.runAsync(() => intent(o2, 'org.example.two'));
        may = true;
        await t.pump(const Duration(seconds: 1));
        await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
        expect(textOf(t, ZeconnectKeys.error),
            'Two apps tried to connect at once, so neither was connected. Try again from the app.');
        expect(z.connector!.phase, WalletPhase.idle);
        expect(z.returnPackage, isNull);
        expect(platform.sent.where((s) => s.$2['package'] == 'org.example.two'), isEmpty,
            reason: 'the second app is never woken');
        await t.pumpWidget(const SizedBox());
        z.dispose();
        one.close();
        two.close();
      });
    }

    testWidgets('two offers held while a handed-over pairing is in progress end that pairing too', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      var may = true;
      final app = returningApp();
      final offer = (await t.runAsync(() => app.offer()))!;
      await t.pumpWidget(host(z, ui, connect: false, canSurface: () => may));
      await t.runAsync(() => intent(offer, 'org.example.app'));
      await drive(t, () => z.connector?.phase == WalletPhase.handshaking && platform.sent.isNotEmpty);
      // The person leaves Connect an app and locks the wallet.
      await t.tap(find.descendant(of: find.byType(ZeconnectConnectScreen), matching: find.byType(BackButton)));
      await t.pumpAndSettle();
      may = false;
      final two = returningApp();
      final three = returningApp();
      await t.runAsync(() async => intent(await two.offer(), 'org.example.two'));
      await t.runAsync(() async => intent(await three.offer(), 'org.example.three'));
      for (var i = 0; i < 5; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump(const Duration(milliseconds: 200));
      }
      expect(find.byType(ZeconnectConnectScreen), findsNothing);
      expect(z.connector!.phase, WalletPhase.handshaking);
      may = true;
      await t.pump(const Duration(seconds: 1));
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error),
          'Two apps tried to connect at once, so neither was connected. Try again from the app.');
      await drive(t, () => z.connector!.phase == WalletPhase.idle);
      two.close();
      three.close();
      await end(t, z, app);
    });

    testWidgets('an offer held past its expiry does not refuse the next one', (t) async {
      final z = newSession(t);
      var may = false;
      final app = returningApp();
      // An offer whose expiry (§2: after the version, psk and commit) passed
      // at unix second 1, handed over while nothing may open.
      final stale = List<int>.filled(127, 3)..[0] = 1;
      for (var i = 65; i < 73; i++) {
        stale[i] = i == 72 ? 1 : 0;
      }
      final staleText = '$offerTextPrefix${base64Url.encode(stale).replaceAll('=', '')}';
      await t.pumpWidget(host(z, Wallet(), connect: false, canSurface: () => may));
      await t.runAsync(() => intent(staleText, 'org.example.stale'));
      await t.runAsync(() async => intent(await app.offer(), 'org.example.app'));
      await t.pump(const Duration(milliseconds: 200));
      expect(find.byType(ZeconnectConnectScreen), findsNothing);
      may = true;
      await t.pump(const Duration(seconds: 1));
      await drive(t, () => z.connector?.phase == WalletPhase.handshaking);
      expect(find.byKey(ZeconnectKeys.error), findsNothing);
      expect(z.returnPackage, 'org.example.app');
      await end(t, z, app);
    });

    testWidgets('one offer handed over while nothing may open still pairs when it may', (t) async {
      final z = newSession(t);
      var may = false;
      final app = returningApp();
      final offer = (await t.runAsync(() => app.offer()))!;
      await t.pumpWidget(host(z, Wallet(), connect: false, canSurface: () => may));
      await t.runAsync(() => intent(offer, 'org.example.app'));
      await t.runAsync(() => intent('zeconnect1w', 'org.example.app'));
      await t.runAsync(() => intent(42, 'org.example.other'));
      may = true;
      await t.pump(const Duration(seconds: 1));
      await drive(t, () => z.connector?.phase == WalletPhase.handshaking && platform.sent.isNotEmpty);
      expect(find.byKey(ZeconnectKeys.error), findsNothing);
      await end(t, z, app);
    });

    for (final how in ['paused', 'canSurface false']) {
      testWidgets('locked ($how) with Connect an app open: an offer starts nothing until the wallet is usable', (t) async {
        final z = newSession(t);
        var may = true;
        final app = returningApp();
        final offer = (await t.runAsync(() => app.offer()))!;
        await t.pumpWidget(host(z, Wallet(), canSurface: () => may));
        await drive(t, () => find.byKey(ZeconnectKeys.offerField).evaluate().isNotEmpty);
        if (how == 'paused') {
          z.pause();
        } else {
          may = false;
        }
        await t.runAsync(() => intent(offer, 'org.example.app'));
        for (var i = 0; i < 20; i++) {
          await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
          await t.pump(const Duration(milliseconds: 200));
        }
        expect((z.connector!.phase, z.paused, platform.sent.length), (WalletPhase.idle, how == 'paused', 0));
        // Unlocked, with nothing paired.
        may = true;
        if (how == 'paused') await z.openForRequests();
        await t.pump(const Duration(seconds: 1));
        await drive(t, () => platform.sent.isNotEmpty);
        expect(z.connector!.phase, WalletPhase.handshaking);
        expect(find.byType(ZeconnectConnectScreen), findsOneWidget);
        expect(z.returnPackage, 'org.example.app');
        await end(t, z, app);
      });
    }

    testWidgets('a second offer just after the unlock, before the waiting one is passed on, is refused with it', (t) async {
      final z = newSession(t);
      final (one, two) = (returningApp(), returningApp());
      final o1 = (await t.runAsync(() => one.offer()))!;
      final o2 = (await t.runAsync(() => two.offer()))!;
      var may = false;
      await t.pumpWidget(host(z, Wallet(), canSurface: () => may));
      await drive(t, () => find.byKey(ZeconnectKeys.offerField).evaluate().isNotEmpty);
      await t.runAsync(() => intent(o1, 'org.example.one'));
      may = true;
      await t.runAsync(() => intent(o2, 'org.example.two'));
      await t.pump(const Duration(seconds: 1));
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error),
          'Two apps tried to connect at once, so neither was connected. Try again from the app.');
      expect((z.connector!.phase, platform.sent.length), (WalletPhase.idle, 0));
      two.close();
      await end(t, z, one);
    });

    testWidgets('an offer that expired while the wallet was locked pairs nothing and says so', (t) async {
      final z = newSession(t);
      final app = returningApp();
      final offer = (await t.runAsync(() => app.offer(ttl: 60)))!;
      await t.pumpWidget(host(z, Wallet()));
      await drive(t, () => find.byKey(ZeconnectKeys.offerField).evaluate().isNotEmpty);
      z.pause();
      await t.runAsync(() => intent(offer, 'org.example.app'));
      clockSkew = 61;
      addTearDown(() => clockSkew = 0);
      await z.openForRequests();
      await t.pump(const Duration(seconds: 1));
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error), 'That code has expired. Ask the app for a new one.');
      expect((z.connector!.phase, platform.sent.length), (WalletPhase.idle, 0));
      await end(t, z, app);
    });

    testWidgets('an offer that waits out a handed-over pairing under way is refused with it (§2.2)', (t) async {
      final z = newSession(t);
      final (one, two) = (returningApp(), returningApp());
      final o1 = (await t.runAsync(() => one.offer(ttl: 60)))!;
      final o2 = (await t.runAsync(() => two.offer()))!;
      await t.pumpWidget(host(z, Wallet()));
      await drive(t, () => find.byKey(ZeconnectKeys.offerField).evaluate().isNotEmpty);
      await t.runAsync(() => intent(o1, 'org.example.one'));
      await drive(t, () => platform.sent.isNotEmpty);
      z.pause();
      await t.runAsync(() => intent(o2, 'org.example.two'));
      // The first ends by its expiry before the wallet is unlocked.
      clockSkew = 61;
      addTearDown(() => clockSkew = 0);
      await z.openForRequests();
      await t.pump(const Duration(seconds: 1));
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error),
          'Two apps tried to connect at once, so neither was connected. Try again from the app.');
      await drive(t, () => z.connector!.phase == WalletPhase.idle);
      expect(platform.sent.where((s) => s.$2['package'] == 'org.example.two'), isEmpty);
      two.close();
      await end(t, z, one);
    });

    testWidgets('a wake no app takes ends the pairing', (t) async {
      final z = newSession(t);
      platform.delivers = (c) => (c.arguments as Map)['text'] != 'zeconnect1w';
      final app = returningApp();
      final offer = (await t.runAsync(() => app.offer()))!;
      await t.pumpWidget(host(z, Wallet(), connect: false));
      await t.runAsync(() => intent(offer, 'org.example.app'));
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error), 'Could not reach the app to connect. Try again from the app.');
      expect(z.connector!.phase, WalletPhase.idle);
      await end(t, z, app);
    });

    testWidgets('a return no app takes disconnects the approved app', (t) async {
      final z = newSession(t);
      platform.delivers = (c) => (c.arguments as Map)['text'] == 'zeconnect1w';
      final ui = Wallet();
      final app = await toApproval(t, z, ui);
      await consent(t, ZeconnectKeys.approve);
      await drive(t, () => find.byKey(ZeconnectKeys.error).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.error), 'Could not return to the app, so Kit Wallet disconnected it.');
      expect((z.connector!.phase, z.account), (WalletPhase.idle, null));
      await end(t, z, app);
    });
  });

  group('Review payment', () {
    testWidgets('a request opens by itself with its payees, code and fee; approving pays and answers broadcast',
        (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      final id = await request(t, app, [
        const PaymentSpec(address: orchardUa2, amountZat: 1000, label: 'Ana'),
        const PaymentSpec(address: orchardSaplingUa4, amountZat: 250000000, label: null),
      ]);
      await drive(t, () => find.byKey(ZeconnectKeys.review(hexOf(id))).evaluate().isNotEmpty, poll: z);
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.requestCode), (await t.runAsync(() async => app.requestCode(id)))!);
      expect(textOf(t, ZeconnectKeys.payeeAmount(0)), '0.00001 ZEC');
      expect(textOf(t, ZeconnectKeys.payeeLabel(0)), 'Ana');
      expect(textOf(t, ZeconnectKeys.payeeAddress(0)), isNot(orchardUa2), reason: 'shortened');
      expect(find.byKey(ZeconnectKeys.payeeLabel(1)), findsNothing);
      expect(textOf(t, ZeconnectKeys.payeeAmount(1)), '2.5 ZEC');
      await t.tap(find.byKey(ZeconnectKeys.fullAddress(0)));
      await t.pump();
      expect(textOf(t, ZeconnectKeys.payeeAddress(0)), orchardUa2);
      expect(textOf(t, ZeconnectKeys.fee), '0.0001 ZEC');
      expect(textOf(t, ZeconnectKeys.total), '0.00011 ZEC');

      ui.sendGate = Completer<void>();
      await t.ensureVisible(find.byKey(ZeconnectKeys.approve));
      await consent(t, ZeconnectKeys.approve);
      await drive(t, () => z.connector!.requests.isEmpty || find.text('Sending…').evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Sending…');
      expect(find.byKey(ZeconnectKeys.done), findsNothing);
      // Back is refused while sending.
      await t.binding.handlePopRoute();
      await t.pump();
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Sending…');
      ui.sendGate!.complete();
      final ev = await appEvent(t, app) as EventPaymentResult;
      expect((ev.result.status, hexOf(ev.result.txid)), (ResultStatus.broadcast, explorer));
      expect(ui.sends, [hexOf(id)]);
      expect(ui.released, 0);
      await drive(t, () => find.byKey(ZeconnectKeys.answer).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Sent');
      await t.tap(find.byKey(ZeconnectKeys.done));
      await t.pumpAndSettle();
      expect(find.byKey(ZeconnectKeys.paired), findsOneWidget);
      await end(t, z, app);
    });

    testWidgets('while the wallet prepares, neither button shows; declining then releases and answers declined', (t) async {
      final z = newSession(t);
      final ui = Wallet()..prepareGate = Completer<void>();
      final app = await paired(t, z, ui);
      final id = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.review(hexOf(id))).evaluate().isNotEmpty, poll: z);
      expect(find.text('Working out the fee…'), findsOneWidget);
      expect(find.byKey(ZeconnectKeys.fee), findsNothing);
      expect(find.byType(CircularProgressIndicator), findsOneWidget);
      expect(find.byKey(ZeconnectKeys.decline, skipOffstage: false), findsNothing);
      expect(find.byKey(ZeconnectKeys.approve, skipOffstage: false), findsNothing);
      ui.prepareGate!.complete();
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty);
      await t.ensureVisible(find.byKey(ZeconnectKeys.decline));
      await t.tap(find.byKey(ZeconnectKeys.decline));
      final ev = await appEvent(t, app) as EventPaymentResult;
      expect((hexOf(ev.result.requestId), ev.result.status), (hexOf(id), ResultStatus.declined));
      expect(ui.sends, isEmpty);
      expect(ui.released, 1);
      await drive(t, () => find.byKey(ZeconnectKeys.answer).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Declined');
      await end(t, z, app);
    });

    for (final cannot in [false, true]) {
      testWidgets('large text on a narrow phone: both buttons whole and side by side${cannot ? ', when it cannot pay' : ''}', (t) async {
        final z = newSession(t);
        final ui = Wallet()..cannot = cannot ? const CannotPay('Not enough funds') : null;
        final app = await paired(t, z, ui);
        t.view.physicalSize = const Size(320, 568);
        t.platformDispatcher.textScaleFactorTestValue = 1.5;
        addTearDown(t.platformDispatcher.clearTextScaleFactorTestValue);
        await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
        final review = find.byType(ZeconnectPaymentReview);
        await drive(t, () => review.evaluate().isNotEmpty, poll: z);
        final answer = find.byKey(cannot ? ZeconnectKeys.notBuilt : ZeconnectKeys.approve);
        await t.scrollUntilVisible(answer, 100, scrollable: find.descendant(of: review, matching: find.byType(Scrollable)).first);
        final (no, yes) = (t.getRect(find.byKey(ZeconnectKeys.decline)), t.getRect(answer));
        expect(no.left, greaterThanOrEqualTo(0));
        expect(no.right, lessThan(yes.left));
        expect(yes.right, lessThanOrEqualTo(320));
        for (final b in [find.byKey(ZeconnectKeys.decline), answer]) {
          final text = t.getRect(find.descendant(of: b, matching: find.byType(Text)));
          final box = t.getRect(b);
          expect(box.expandToInclude(text), box, reason: 'the label is inside its button');
        }
        expect(t.takeException(), isNull);
        await end(t, z, app);
      });
    }

    testWidgets('a wallet that cannot pay says why, and the app hears notBuilt with that reason', (t) async {
      final z = newSession(t);
      final ui = Wallet()..cannot = const CannotPay('Not enough funds\nin this account');
      final app = await paired(t, z, ui);
      await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.cannot).evaluate().isNotEmpty, poll: z);
      expect(find.byKey(ZeconnectKeys.approve), findsNothing);
      expect(find.byKey(ZeconnectKeys.decline), findsOneWidget, reason: 'the person may still say no');
      expect(textOf(t, ZeconnectKeys.cannot), 'Kit Wallet cannot pay this request: Not enough funds\nin this account');
      await t.ensureVisible(find.byKey(ZeconnectKeys.notBuilt));
      await consent(t, ZeconnectKeys.notBuilt);
      final ev = await appEvent(t, app) as EventPaymentResult;
      expect((ev.result.status, ev.result.reason), (ResultStatus.notBuilt, 'Not enough funds in this account'));
      expect(ui.sends, isEmpty);

      // Any other failure of the proposal is sent as its text.
      ui.cannot = StateError('proposal failed');
      await t.tap(find.byKey(ZeconnectKeys.done));
      await t.pumpAndSettle();
      await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1001, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.cannot).evaluate().isNotEmpty, poll: z);
      await t.ensureVisible(find.byKey(ZeconnectKeys.notBuilt));
      await consent(t, ZeconnectKeys.notBuilt);
      final ev2 = await appEvent(t, app) as EventPaymentResult;
      expect((ev2.result.status, ev2.result.reason), (ResultStatus.notBuilt, 'Kit Wallet cannot pay this request.'));
      await end(t, z, app);
    });

    testWidgets('leaving the review releases the proposal, answers nothing, and keeps the request listed',
        (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      final id = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty, poll: z);
      await back(t);
      await t.pumpAndSettle();
      expect(find.byKey(ZeconnectKeys.review(hexOf(id))), findsNothing);
      expect(ui.sends, isEmpty);
      expect(ui.released, 1);
      expect(z.connector!.requests.map((r) => r.requestIdHex), [hexOf(id)]);
      expect(z.nextUnsurfaced, isNull, reason: 'not opened again by itself');
      expect(await appEvent(t, app, tries: 30), isNull);

      // It is reviewed again from the list.
      await t.tap(find.byKey(ZeconnectKeys.request(hexOf(id))));
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty);
      await t.ensureVisible(find.byKey(ZeconnectKeys.decline));
      await t.tap(find.byKey(ZeconnectKeys.decline));
      expect((await appEvent(t, app) as EventPaymentResult).result.status, ResultStatus.declined);
      expect(ui.released, 2);
      await end(t, z, app);
    });

    testWidgets('one review at a time: the next request opens when the first closes', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      final r1 = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      final r2 = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1001, label: null)]);
      await drive(t, () => z.connector!.requests.length == 2, poll: z);
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty);
      for (var i = 0; i < 20; i++) {
        pollNow(z);
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump();
      }
      expect(find.byKey(ZeconnectKeys.review(hexOf(r1))), findsOneWidget);
      expect(find.byKey(ZeconnectKeys.review(hexOf(r2))), findsNothing);
      await t.ensureVisible(find.byKey(ZeconnectKeys.decline));
      await t.tap(find.byKey(ZeconnectKeys.decline));
      await drive(t, () => find.byKey(ZeconnectKeys.done).evaluate().isNotEmpty);
      await t.tap(find.byKey(ZeconnectKeys.done));
      await drive(t, () => find.byKey(ZeconnectKeys.review(hexOf(r2))).evaluate().isNotEmpty);
      expect(find.byKey(ZeconnectKeys.review(hexOf(r1))), findsNothing);
      await end(t, z, app);
    });

    testWidgets('an offer handed over while a request is being paid opens Connect an app after the answer',
        (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      await t.tap(find.descendant(of: find.byType(ZeconnectConnectScreen), matching: find.byType(BackButton)));
      await t.pumpAndSettle();
      expect(find.byType(ZeconnectConnectScreen), findsNothing);
      final id = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.review(hexOf(id))).evaluate().isNotEmpty, poll: z);
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty);
      ui.sendGate = Completer<void>();
      await t.ensureVisible(find.byKey(ZeconnectKeys.approve));
      await consent(t, ZeconnectKeys.approve);
      await drive(t, () => ui.sendGate != null && z.paying && find.text('Sending…').evaluate().isNotEmpty);
      final other = TestApp(server.route, wallClock,
          hello: const AppHello(appName: 'Other App', maxZat: 2100000000000000, returnLink: returnLink));
      final offer = (await t.runAsync(() => other.offer()))!;
      await t.runAsync(() => intent(offer, 'org.example.other'));
      for (var i = 0; i < 15; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump(const Duration(milliseconds: 200));
      }
      expect(find.byType(ZeconnectConnectScreen), findsNothing, reason: 'the review sending stays in front');
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Sending…');
      ui.sendGate!.complete();
      await drive(t, () => find.byType(ZeconnectConnectScreen).evaluate().isNotEmpty);
      expect(z.paying, isFalse);
      expect(ui.sends, [hexOf(id)]);
      final ev = await appEvent(t, app) as EventPaymentResult;
      expect(ev.result.status, ResultStatus.broadcast);
      other.close();
      await end(t, z, app);
    });

    testWidgets('a review left while the wallet prepares releases the proposal when it arrives, and is listed', (t) async {
      final z = newSession(t);
      final ui = Wallet()..prepareGate = Completer<void>();
      final app = await paired(t, z, ui);
      final id = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.review(hexOf(id))).evaluate().isNotEmpty, poll: z);
      await back(t);
      await t.pumpAndSettle();
      expect(ui.released, 0);
      ui.prepareGate!.complete();
      await drive(t, () => ui.released == 1);
      expect(ui.sends, isEmpty);
      expect(z.connector!.requests.length, 1);
      expect(find.byKey(ZeconnectKeys.request(hexOf(id))), findsOneWidget);
      expect(await appEvent(t, app, tries: 30), isNull, reason: 'leaving answers nothing');
      await end(t, z, app);
    });

    testWidgets('a request waits while the wallet says no review may open, and opens when it may', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      var may = true;
      final app = await paired(t, z, ui, canSurface: () => may);
      may = false;
      final id = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => z.connector!.requests.isNotEmpty, poll: z);
      for (var i = 0; i < 10; i++) {
        pollNow(z);
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump();
      }
      expect(find.byKey(ZeconnectKeys.review(hexOf(id))), findsNothing);
      may = true;
      await drive(t, () => find.byKey(ZeconnectKeys.review(hexOf(id))).evaluate().isNotEmpty, poll: z);
      await end(t, z, app);
    });

    testWidgets('coming to the front reads the mailbox, and the request the app sent opens', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      final id = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      for (var i = 0; i < 10; i++) {
        await t.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 10)));
        await t.pump();
      }
      expect(z.connector!.requests, isEmpty, reason: 'no poll has run');
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await drive(t, () => find.byKey(ZeconnectKeys.review(hexOf(id))).evaluate().isNotEmpty);
      await end(t, z, app);
    });

    testWidgets('a request the app ends under the review sends nothing and releases the proposal', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty, poll: z);
      await t.runAsync(() => app.revoke());
      await drive(t, () => find.byKey(ZeconnectKeys.requestGone).evaluate().isNotEmpty, poll: z);
      expect(ui.sends, isEmpty);
      expect(ui.released, 1);
      await t.tap(find.byKey(ZeconnectKeys.done));
      await t.pumpAndSettle();
      expect(find.byKey(ZeconnectKeys.endedByApp), findsOneWidget);
      await end(t, z, app);
    });

    for (final (name, text) in [
      ('expires', 'This request expired. Nothing was sent.'),
      ('is withdrawn', 'Test App took this request back. Nothing was sent.'),
    ]) {
      testWidgets('a request that $name under the review closes it, says which, and answers notBuilt', (t) async {
        final z = newSession(t);
        final ui = Wallet();
        final app = await paired(t, z, ui);
        final id = await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
        await drive(t, () => find.byKey(ZeconnectKeys.approve).evaluate().isNotEmpty, poll: z);
        if (name == 'expires') {
          clockSkew = 3601;
          addTearDown(() => clockSkew = 0);
        } else {
          await t.runAsync(() => app.withdraw(id));
        }
        await drive(t, () => find.byKey(ZeconnectKeys.requestGone).evaluate().isNotEmpty, poll: z);
        expect(textOf(t, ZeconnectKeys.requestGone), text);
        expect((ui.sends.length, ui.released), (0, 1));
        final ev = await appEvent(t, app);
        expect((ev! as EventPaymentResult).result.status, ResultStatus.notBuilt);
        clockSkew = 0;
        await end(t, z, app);
      });
    }

    testWidgets('a request that expired since the last poll is not paid on approval', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.approve).evaluate().isNotEmpty, poll: z);
      z.pause();
      await drive(t, () => inflight == null);
      clockSkew = 3601;
      addTearDown(() => clockSkew = 0);
      await consent(t, ZeconnectKeys.approve);
      await drive(t, () => find.byKey(ZeconnectKeys.statusTitle).evaluate().isNotEmpty);
      expect(find.text('This request expired. Nothing was sent.'), findsOneWidget);
      expect(ui.sends, isEmpty);
      clockSkew = 0;
      await end(t, z, app);
    });

    testWidgets('an answer whose record cannot be written is not sent; the person can try again', (t) async {
      final s = Secrets();
      final z = newSession(t, s);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      await request(t, app, [const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      await drive(t, () => find.byKey(ZeconnectKeys.fee).evaluate().isNotEmpty, poll: z);
      s.failWrite = (k) => k == const SessionKeys().records;
      await t.ensureVisible(find.byKey(ZeconnectKeys.decline));
      await t.tap(find.byKey(ZeconnectKeys.decline));
      await drive(t, () => find.byKey(ZeconnectKeys.answerFailed).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.answerFailed), 'The answer could not be saved, so it was not sent. Try again.');
      expect(await appEvent(t, app, tries: 20), isNull);
      // The proposal is kept: Approve, still offered, pays a live proposal.
      expect(ui.released, 0);
      await frames(t, 1500);
      expect(live(t, ZeconnectKeys.approve), isTrue);
      s.failWrite = null;
      await t.ensureVisible(find.byKey(ZeconnectKeys.decline));
      await t.tap(find.byKey(ZeconnectKeys.decline));
      expect((await appEvent(t, app) as EventPaymentResult).result.status, ResultStatus.declined);
      expect(ui.released, 1);
      await end(t, z, app);
    });
  });

  group('Review swap payment', () {
    Future<(TestApp, Uint8List)> swapReview(WidgetTester t, ZeconnectSession z, Wallet ui,
        {SwapPaymentSpec spec = usdc}) async {
      final app = await paired(t, z, ui);
      final id = (await t.runAsync(() => app.requestSwap(spec)))!;
      await drive(t, () => find.byKey(ZeconnectKeys.swapReview(hexOf(id))).evaluate().isNotEmpty, poll: z);
      await drive(t, () => !find.text('Getting a quote…').evaluate().isNotEmpty);
      return (app, id);
    }

    testWidgets('the recipient reads as the address paid, escapes decoded (SWAP §2 rule 3)', (t) async {
      final z = newSession(t);
      final ui = Wallet()..quoteExpiresAt = DateTime.now().add(const Duration(minutes: 10));
      const near = SwapPaymentSpec(
          zat: 718453,
          asset: 'near:mainnet/nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1',
          recipient: 'alice%5Fbob.near',
          label: '',
          expires: 0);
      final (app, _) = await swapReview(t, z, ui, spec: near);
      expect(textOf(t, ZeconnectKeys.swapRecipient), 'alice_bob.near');
      await end(t, z, app);
    });

    test('shownRecipient decodes only to printable ASCII', () {
      expect(shownRecipient('alice%5Fbob.near'), 'alice_bob.near');
      expect(shownRecipient('0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2'), '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2');
      // a decoded space, line break, direction override or non-ASCII letter
      // would change how the line reads: shown as written
      for (final raw in ['a%20b', 'a%0Ab', 'a%E2%80%AEb', 'caf%C3%A9']) {
        expect(shownRecipient(raw), raw);
      }
    });

    testWidgets('shows what SWAP §2 rule 6 lists; approving pays the deposit and answers with it', (t) async {
      final z = newSession(t);
      final ui = Wallet()..quoteExpiresAt = DateTime.now().add(const Duration(minutes: 10));
      final (app, id) = await swapReview(t, z, ui);
      expect(textOf(t, ZeconnectKeys.requestCode), (await t.runAsync(() async => app.requestCode(id)))!);
      expect(textOf(t, ZeconnectKeys.swapLabel), 'Ana');
      expect(textOf(t, ZeconnectKeys.swapRecipient), usdc.recipient);
      // the asset reads by the wallet's name; the CAIP-19 id is one tap away
      expect(textOf(t, ZeconnectKeys.swapAssetName), 'USDC on Base');
      expect(find.textContaining('eip155'), findsNothing);
      await t.pump(const Duration(seconds: 1)); // the review's route transition ends
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapTokenId));
      await t.tap(find.byKey(ZeconnectKeys.swapTokenId));
      await t.pump();
      expect(textOf(t, ZeconnectKeys.swapAsset), usdc.asset);
      expect(textOf(t, ZeconnectKeys.swapZat), '0.00718453 ZEC');
      expect(textOf(t, ZeconnectKeys.swapProvider), 'Provider One');
      expect(textOf(t, ZeconnectKeys.swapQuoted), '7.18 USDC, at least 7.10 USDC');
      expect(textOf(t, ZeconnectKeys.swapDeposit), deposit.depositAddress);
      expect(textOf(t, ZeconnectKeys.swapFee), '0.00015 ZEC');
      expect(textOf(t, ZeconnectKeys.swapTotal), '0.00733453 ZEC');
      expect(find.byKey(ZeconnectKeys.swapPublic), findsOneWidget);
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapApprove));
      await consent(t, ZeconnectKeys.swapApprove);
      final ev = await appEvent(t, app) as EventSwapPaymentResult;
      expect((ev.result.status, ev.result.depositAddress, ev.result.provider),
          (ResultStatus.broadcast, deposit.depositAddress, deposit.provider));
      expect(ui.sends, [hexOf(id)]);
      await drive(t, () => find.byKey(ZeconnectKeys.swapAnswer).evaluate().isNotEmpty);
      await end(t, z, app);
    });

    testWidgets('a swap approved while the records cannot be read says nothing was sent, and stays open', (t) async {
      final s = Secrets();
      final z = newSession(t, s);
      final ui = Wallet()..quoteExpiresAt = DateTime.now().add(const Duration(minutes: 10));
      final (app, id) = await swapReview(t, z, ui);
      s.failRead = (k) => k == const SessionKeys().records;
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapApprove));
      await consent(t, ZeconnectKeys.swapApprove);
      await drive(t, () => find.byKey(ZeconnectKeys.swapAnswer).evaluate().isNotEmpty);
      s.failRead = null;
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Not sent');
      expect(textOf(t, ZeconnectKeys.swapAnswer),
          'Kit Wallet could not read its records, so nothing was signed and the app was told nothing. '
          'The request stays open; try again later.');
      expect(find.textContaining('Built'), findsNothing);
      expect(ui.sends, isEmpty);
      expect(ui.released, 1);
      expect(z.connector!.swapRequests.map((r) => r.requestIdHex), [hexOf(id)]);
      expect(await appEvent(t, app, tries: 20), isNull);
      await t.tap(find.byKey(ZeconnectKeys.done));
      await t.pumpAndSettle();
      expect(find.byType(ZeconnectSwapReview), findsNothing);
      await end(t, z, app);
    });

    testWidgets('declining a swap releases the quote and answers declined, with no deposit', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final (app, _) = await swapReview(t, z, ui);
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapDecline));
      await t.tap(find.byKey(ZeconnectKeys.swapDecline));
      final ev = await appEvent(t, app) as EventSwapPaymentResult;
      expect((ev.result.status, ev.result.depositAddress), (ResultStatus.declined, ''));
      expect(ui.sends, isEmpty);
      expect(ui.released, 1);
      await end(t, z, app);
    });

    testWidgets('a quote expired when it arrives is not shown; the app hears notBuilt', (t) async {
      final z = newSession(t);
      final ui = Wallet()..quoteExpiresAt = DateTime.now().subtract(const Duration(seconds: 1));
      final (app, _) = await swapReview(t, z, ui);
      expect(find.byKey(ZeconnectKeys.swapApprove), findsNothing);
      expect(find.byKey(ZeconnectKeys.swapDeposit), findsNothing);
      expect(textOf(t, ZeconnectKeys.swapCannot), contains('The quote expired before it could be shown.'));
      expect(ui.released, 1);
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapNotBuilt));
      await consent(t, ZeconnectKeys.swapNotBuilt);
      final ev = await appEvent(t, app) as EventSwapPaymentResult;
      expect((ev.result.status, ev.result.reason), (ResultStatus.notBuilt, 'The quote expired before it could be shown.'));
      expect(ui.sends, isEmpty);
      await end(t, z, app);
    });

    testWidgets('a quote that expires while the review is open is not paid on approval', (t) async {
      final z = newSession(t);
      // The quote's three seconds start when the review asks for it, after
      // pairing, however long that took.
      final ui = Wallet()..quoteLife = const Duration(seconds: 3);
      final (app, _) = await swapReview(t, z, ui);
      expect(find.byKey(ZeconnectKeys.swapDeposit), findsOneWidget);
      final by = ui.quotedUntil!;
      await t.runAsync(() => Future<void>.delayed(by.difference(DateTime.now()) + const Duration(milliseconds: 50)));
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapApprove));
      await consent(t, ZeconnectKeys.swapApprove);
      final ev = await appEvent(t, app) as EventSwapPaymentResult;
      expect((ev.result.status, ev.result.reason, ev.result.depositAddress),
          (ResultStatus.notBuilt, 'The quote expired before approval; ask again.', ''));
      expect(ui.sends, isEmpty);
      expect(ui.released, 1);
      await end(t, z, app);
    });

    testWidgets('a quote that runs out between the approval and the signing is not paid', (t) async {
      final s = SlowSecrets();
      final z = newSession(t, s);
      final ui = Wallet()..quoteLife = const Duration(seconds: 6);
      final (app, _) = await swapReview(t, z, ui);
      await drive(t, () => inflight == null);
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapApprove));
      await consent(t, ZeconnectKeys.swapApprove);
      final by = ui.quotedUntil!;
      expect(DateTime.now().isBefore(by), isTrue, reason: 'the quote is live at the tap');
      s.gate = Completer<void>();
      await drive(t, () => s.waiting > 0);
      // The session's clock here counts whole seconds.
      await t.runAsync(() => Future<void>.delayed(by.difference(DateTime.now()) + const Duration(milliseconds: 1100)));
      s.gate!.complete();
      s.gate = null;
      final ev = await appEvent(t, app) as EventSwapPaymentResult;
      expect((ev.result.status, ev.result.reason, ev.result.depositAddress),
          (ResultStatus.notBuilt, quoteExpiredReason, ''));
      expect((ui.sends.length, ui.released), (0, 1));
      await drive(t, () => find.byKey(ZeconnectKeys.swapAnswer).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.swapAnswer), contains(quoteExpiredReason));
      await end(t, z, app);
    });

    testWidgets('a swap whose signing began and whose record is gone offers no decision', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final app = await paired(t, z, ui);
      z.reviewOpened('held back'); // no review opens by itself
      final id = (await t.runAsync(() => app.requestSwap(usdc)))!;
      final row = find.byKey(ZeconnectKeys.swapRequest(hexOf(id)));
      await drive(t, () => row.evaluate().isNotEmpty, poll: z);
      await drive(t, () => inflight == null);
      Outcome<void>? marked;
      unawaited(z.connector!.markSigning(id).then((o) => marked = o));
      await drive(t, () => marked != null);
      expect(marked, isA<Done<void>>());
      await t.tap(row);
      await drive(t, () => find.byKey(ZeconnectKeys.swapAnswer).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Not confirmed sent');
      expect(find.byKey(ZeconnectKeys.swapDecline), findsNothing);
      expect(find.byKey(ZeconnectKeys.swapApprove), findsNothing);
      expect(ui.prepared, 0);
      expect(await appEvent(t, app, tries: 20), isNull);
      z.reviewClosed();
      await end(t, z, app);
    });

    testWidgets('declining as the signing begins elsewhere never reads as declined', (t) async {
      final z = newSession(t);
      final ui = Wallet();
      final (app, id) = await swapReview(t, z, ui);
      Outcome<void>? marked;
      unawaited(z.connector!.markSigning(id).then((o) => marked = o));
      await drive(t, () => marked != null);
      await t.ensureVisible(find.byKey(ZeconnectKeys.swapDecline));
      await t.tap(find.byKey(ZeconnectKeys.swapDecline));
      await drive(t, () => find.byKey(ZeconnectKeys.swapAnswer).evaluate().isNotEmpty);
      expect(textOf(t, ZeconnectKeys.statusTitle), 'Not confirmed sent');
      expect(await appEvent(t, app, tries: 20), isNull);
      await end(t, z, app);
    });
  });
}
