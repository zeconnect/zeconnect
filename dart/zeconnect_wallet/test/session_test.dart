// ZeconnectSession over the real core and the real mailbox; the app side
// is played by TestApp through the same binding.
//
//   (cd ../../ffi && cargo build --features dev-relay)
//   (cd ../../mailbox && cargo build --bin zeconnect-mailbox --bin zeconnect-ohttp-relay)
//   flutter test test/session_test.dart
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart';
import 'package:zeconnect_wallet/testing.dart' show TestApp, TestMailbox;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'support.dart';

const port = int.fromEnvironment('ZECONNECT_SESSION_TEST_PORT', defaultValue: 18797);

// CONNECT §6.3 vector: a testnet txid in explorer byte order.
const explorer = '64f0bd7fe30ce23753358fe3a2dc835b8fba9c0274c4e2c54a6f73114cb55639';

/// Seconds the wallets' clocks here run ahead of the app's.
int clockSkew = 0;

/// The time every session reads while set, whatever the machine takes.
int? clockAt;
int wallClock() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

const usdc = SwapPaymentSpec(
    zat: 718453,
    asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
    recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2',
    label: 'Ana',
    expires: 0);
const quoted = SwapDeposit(
    provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe', quoted: '7.18');

class Secrets implements SecretStrings {
  final m = <String, String>{};

  /// Every write whose key this accepts throws, as a locked store does.
  bool Function(String key)? failWrite;

  /// Every read whose key this accepts throws, as an unreadable store does.
  bool Function(String key)? failRead;

  /// How long each read and write takes, as over a platform channel: a
  /// read returns what was stored when it started.
  Duration lag = Duration.zero;

  @override
  Future<String?> read(String key) async {
    if (failRead?.call(key) ?? false) throw StateError('store unreadable');
    final v = m[key];
    if (lag > Duration.zero) await Future<void>.delayed(lag);
    return v;
  }
  @override
  Future<void> write(String key, String value) async {
    if (lag > Duration.zero) await Future<void>.delayed(lag);
    if (failWrite?.call(key) ?? false) throw StateError('store locked');
    m[key] = value;
  }

  /// Every delete whose key this accepts throws, as a locked store does.
  bool Function(String key)? refuseDelete;

  @override
  Future<void> delete(String key) async {
    if (refuseDelete?.call(key) ?? false) throw StateError('store locked');
    m.remove(key);
  }
}

class Ledger implements WalletLedger {
  Map<String, HistoryTx> txs = {};
  bool scanned = true;

  /// The scanned height, and the expiry height of a transaction built now;
  /// [expiryHeight] throws while [expiry] is null.
  int height = 1000;
  int? expiry = 1040;
  List<MinedPayment> mined = [];

  /// The outputs [paying] was asked for.
  final sought = <List<(String, int)>>[];
  final asked = <String>[];
  @override
  Future<Map<String, HistoryTx>> history(String account) async {
    asked.add(account);
    return txs;
  }

  @override
  bool fullyScanned(String account) => scanned;

  @override
  Future<int> scannedTo(String account) async => height;

  @override
  Future<int> expiryHeight(String account) async => expiry ?? (throw StateError('tip unknown'));

  @override
  Future<List<MinedPayment>> paying(String account, List<(String, int)> outputs) async {
    sought.add(outputs);
    return mined;
  }
}

WalletHello hello({Network network = Network.test, bool queries = true}) => WalletHello(
    walletName: 'Kit Wallet',
    network: network,
    multiRecipient: true,
    nu63: true,
    queries: queries,
    maxPayments: 0,
    swaps: true,
    handoffReturn: true,
    lifecycle: queries);

void main() {
  late TestMailbox server;

  setUpAll(() async {
    loadHostLibrary();
    server = await startMailbox(port);
  });
  tearDownAll(() => server.kill());

  ZeconnectSession session(Secrets s, {Ledger? ledger, String network = 'test'}) => ZeconnectSession(
        hello: () => switch (networkNamed(network)) {
          null => null,
          final n => hello(network: n),
        },
        secrets: s,
        ledger: ledger ?? Ledger(),
        clock: () => clockAt ?? wallClock() + clockSkew,
      );

  Future<void> until(ZeconnectSession z, bool Function() done) async {
    for (var i = 0; i < 200 && !done(); i++) {
      await z.connector!.poll();
      if (!done()) await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    expect(done(), isTrue);
  }

  /// Pairs [z] with a new app, up to the comparison of the codes.
  Future<TestApp> toCode(ZeconnectSession z) async {
    final app = TestApp(server.route, wallClock);
    expect(await z.pair(await app.offer()), isA<Done<String>>());
    for (var i = 0; i < 100 && !await app.acceptMsg1(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await until(z, () => z.connector!.phase == WalletPhase.confirming);
    return app;
  }

  /// Pairs [z] with a new app and confirms with account 'acct-1'.
  Future<TestApp> paired(ZeconnectSession z) async {
    final app = await toCode(z);
    expect(await z.confirm('acct-1'), isA<Done<HandoffReturn?>>());
    return app;
  }

  Future<Uint8List> request(TestApp app, int zat) =>
      app.request([PaymentSpec(address: orchardUa2, amountZat: zat, label: null)]);

  /// A new request of [app]'s, read by [z].
  Future<Uint8List> requested(ZeconnectSession z, TestApp app) async {
    final id = await request(app, 1000);
    await until(z, () => z.connector!.requests.any((r) => r.requestIdHex == hexOf(id)));
    return id;
  }

  Future<PaymentResult> result(TestApp app) async {
    final ev = await app.nextEvent(tries: 200);
    return (ev! as EventPaymentResult).result;
  }

  test('a wallet with its own relay pairs through it, and the app through the offer\'s', () async {
    final urls = <String>[];
    final z = ZeconnectSession(
      hello: hello,
      secrets: Secrets(),
      ledger: Ledger(),
      httpClient: () => _OpenRelayClient(urls),
      ohttpRelay: '$_ownRelay/',
    );
    final app = await paired(z);
    expect(urls, isNotEmpty);
    expect(urls.toSet(), {'$_ownRelay/${server.route.relay}'});
    z.dispose();
    app.close();
  });

  test('the account is known as soon as the connector is paired, and only while it is', () async {
    final s = Secrets();
    final z = session(s);
    final app = await toCode(z);
    s.failWrite = (k) => k == z.keys.connector;
    expect(await z.confirm('acct-0'), isA<Refused<HandoffReturn?>>());
    expect((z.account, s.m[z.keys.account]), (null, null));
    s.failWrite = null;
    final confirming = z.confirm('acct-1');
    while (z.connector!.phase != WalletPhase.paired) {
      await Future<void>.delayed(Duration.zero);
    }
    expect(z.account, 'acct-1');
    expect(await confirming, isA<Done<HandoffReturn?>>());
    // a second confirm is refused and changes nothing
    expect(await z.confirm('acct-2'), isA<Refused<HandoffReturn?>>());
    expect((z.account, s.m[z.keys.account]), ('acct-1', 'acct-1'));
    z.dispose();
    app.close();
  });

  group('a request that ends before it is signed (§6.7)', () {
    for (final how in ['expired', 'withdrawn']) {
      for (final swap in [false, true]) {
        test('$how at the moment of signing: nothing is sent, not built is recorded (swap: $swap)', () async {
          final s = Secrets();
          final z = session(s);
          final app = await paired(z);
          final c = z.connector!;
          final id = swap ? await app.requestSwap(usdc) : await request(app, 1000);
          await until(z, () => c.requests.length + c.swapRequests.length == 1);
          var (sends, released) = (0, 0);
          Future<SendResult> send() async {
            sends++;
            return (end: SendEnd.broadcast, txid: explorer, reason: '');
          }

          Future<void> release() async => released++;
          Future<void>? poll;
          if (how == 'withdrawn') {
            await app.withdraw(id);
            // the poll that reads the withdrawal is under way at the approval
            poll = c.poll();
          } else {
            clockSkew = 3601;
          }
          final a = swap
              ? await z.paySwapAndAnswer(id, quoted, send, expiresAt: null, release: release)
              : await z.payAndAnswer(id, send, release: release);
          await poll;
          clockSkew = 0;
          final reason = how == 'expired' ? requestExpiredReason : requestWithdrawnReason;
          expect((a as NotBuilt).reason, reason);
          expect((sends, released), (0, 1));
          expect((await z.records.load())[id]!.state, RecordState.notBuilt);
          final ev = await app.nextEvent(tries: 200);
          final status = swap ? (ev! as EventSwapPaymentResult).result.status : (ev! as EventPaymentResult).result.status;
          expect(status, ResultStatus.notBuilt);
          expect(await app.nextEvent(tries: 3), isNull, reason: 'answered once');
          z.dispose();
          app.close();
        });
      }
    }

    test('what was answered stands: a later decision changes neither the record nor the status answer', () async {
      final z = session(Secrets());
      final app = await paired(z);
      final id = await request(app, 1000);
      await until(z, () => z.connector!.requests.length == 1);
      await app.withdraw(id);
      await until(z, () => z.connector!.requests.isEmpty);
      expect((await result(app)).status, ResultStatus.notBuilt);
      expect(await z.answer(id, const Declined()), isA<Refused<void>>());
      expect((await z.records.load())[id]!.state, RecordState.notBuilt);
      await app.queryRequest(id);
      await z.connector!.poll();
      expect((await app.nextEvent() as EventRequestStatus).answer.state, RequestState.notBuilt);
      z.dispose();
      app.close();
    });

    test('signing under way: an answer from elsewhere is refused, and a withdrawal changes nothing', () async {
      final z = session(Secrets());
      final app = await paired(z);
      final id = await request(app, 1000);
      await until(z, () => z.connector!.requests.length == 1);
      final (started, gate) = (Completer<void>(), Completer<void>());
      final paying = z.payAndAnswer(id, () async {
        started.complete();
        await gate.future;
        return (end: SendEnd.broadcast, txid: explorer, reason: '');
      });
      await started.future;
      expect((await z.answer(id, const Declined()) as Refused).cause, isA<SigningRefused>());
      await app.withdraw(id);
      await z.connector!.poll();
      gate.complete();
      expect(await paying, isA<Broadcast>());
      expect((await result(app)).status, ResultStatus.broadcast);
      z.dispose();
      app.close();
    });
  });

  group('a doubt ends (§6.3)', () {
    /// A request whose send stopped with nothing known, then the ledger of
    /// the wallet that answers for it.
    Future<(ZeconnectSession, TestApp, Uint8List, Ledger)> doubt({Secrets? secrets}) async {
      final l = Ledger();
      final z = session(secrets ?? Secrets(), ledger: l);
      final app = await paired(z);
      final id = await request(app, 1000);
      await until(z, () => z.connector!.requests.length == 1);
      expect(await z.payAndAnswer(id, () async => throw StateError('cut off')), isA<BuiltUnsent>());
      expect((await result(app)).status, ResultStatus.builtUnsent);
      return (z, app, id, l);
    }

    Future<RequestStatusAnswer> status(ZeconnectSession z, TestApp app, Uint8List id) async {
      await app.queryRequest(id);
      await z.connector!.poll();
      return (await app.nextEvent(tries: 200) as EventRequestStatus).answer;
    }

    test('with the payment found, at the height past which none can be mined', () async {
      final (z, app, id, l) = await doubt();
      l
        ..mined = [(txid: explorer, height: 1003)]
        ..txs = {explorer: const HistoryTx(minedHeight: 1003, expired: false, balanceDelta: -11000)}
        ..height = 1040 + signingMargin;
      expect((await status(z, app, id)).state, RequestState.builtUnsent, reason: 'scanned to the last height, not past it');
      expect(l.sought, isEmpty);
      l.height++;
      final a = await status(z, app, id);
      expect((a.state, a.height, hexOf(a.txid)), (RequestState.mined, 1003, explorer));
      expect(l.sought.single, [(orchardUa2, 1000)]);
      // recorded: it is not looked for again
      await status(z, app, id);
      expect(l.sought, hasLength(1));
      z.dispose();
      app.close();
    });

    test('with none found: not built, and it stays so', () async {
      final (z, app, id, l) = await doubt();
      l.height = 1041 + signingMargin;
      expect((await status(z, app, id)).state, RequestState.notBuilt);
      l.mined = [(txid: explorer, height: 1300)];
      expect((await status(z, app, id)).state, RequestState.notBuilt);
      z.dispose();
      app.close();
    });

    test('a wallet stopped while signing settles after a restart', () async {
      final s = Secrets();
      final z = session(s);
      final app = await paired(z);
      final id = await request(app, 1000);
      await until(z, () => z.connector!.requests.length == 1);
      final started = Completer<void>();
      unawaited(z.payAndAnswer(id, () {
        started.complete();
        return Completer<SendResult>().future;
      }));
      await started.future;
      z.dispose();
      final l = Ledger()..height = 1041 + signingMargin;
      final again = session(s, ledger: l);
      await again.ensureOpen();
      expect((await result(app)).status, ResultStatus.builtUnsent);
      expect((await status(again, app, id)).state, RequestState.notBuilt);
      again.dispose();
      app.close();
    });

    for (final sent in [true, false]) {
      test('not while signing still runs, however far the scan is; then it is '
          '${sent ? 'broadcast' : 'cut off, and settles'}', () async {
        final l = Ledger();
        final z = session(Secrets(), ledger: l);
        final app = await paired(z);
        final id = await request(app, 1000);
        await until(z, () => z.connector!.requests.length == 1);
        final started = Completer<void>();
        final send = Completer<SendResult>();
        final paying = z.payAndAnswer(id, () {
          started.complete();
          return send.future;
        });
        await started.future;
        l.height = 1041 + signingMargin;
        expect((await status(z, app, id)).state, RequestState.builtUnsent);
        expect(l.sought, isEmpty);
        send.complete(sent
            ? (end: SendEnd.broadcast, txid: explorer, reason: '')
            : (end: SendEnd.storedNotSent, txid: null, reason: 'cut off'));
        await paying;
        expect((await result(app)).status, sent ? ResultStatus.broadcast : ResultStatus.builtUnsent);
        if (sent) l.txs = {explorer: const HistoryTx(minedHeight: 1042, expired: false, balanceDelta: -11000)};
        expect((await status(z, app, id)).state, sent ? RequestState.mined : RequestState.notBuilt);
        z.dispose();
        app.close();
      });
    }

    test('nothing is signed without a height above the scanned one', () async {
      final l = Ledger();
      final z = session(Secrets(), ledger: l);
      final app = await paired(z);
      for (final (bad, signs) in [(null, false), (40, false), (1000, false), (1001, true)]) {
        final id = await request(app, 1000);
        await until(z, () => z.connector!.requests.length == 1);
        l.expiry = bad;
        var sends = 0;
        await z.payAndAnswer(id, () async {
          sends++;
          return (end: SendEnd.broadcast, txid: explorer, reason: '');
        });
        expect(sends, signs ? 1 : 0, reason: '$bad');
        expect((await result(app)).status, signs ? ResultStatus.broadcast : ResultStatus.notBuilt);
      }
      z.dispose();
      app.close();
    });
  });

  test('disconnecting answers what is pending first; a store that refuses the end keeps the records', () async {
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    await request(app, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    await request(app, 1001); // not read yet
    expect(await z.disconnect(), isA<Done<void>>());
    for (var i = 0; i < 2; i++) {
      final r = await result(app);
      expect((r.status, r.reason), (ResultStatus.notBuilt, disconnectedReason));
    }
    expect(await app.nextEvent(), isA<EventRevoked>());
    expect(s.m.keys, isNot(contains(z.keys.records)));
    app.close();

    final app2 = await paired(z);
    final id = await request(app2, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    await z.answer(id, const Declined());
    s.failWrite = (k) => k == z.keys.connector;
    expect(await z.disconnect(), isA<Refused<void>>());
    expect((await z.records.load())[id]!.state, RecordState.declined);
    expect(s.m, contains(z.keys.account));
    z.dispose();
    app2.close();
  });

  test('the status of a swap carries the deposit and quote of its result', () async {
    final z = session(Secrets());
    final app = await paired(z);
    final id = await app.requestSwap(usdc);
    await until(z, () => z.connector!.swapRequests.length == 1);
    await z.paySwapAndAnswer(id, quoted, expiresAt: null, () async => (end: SendEnd.broadcast, txid: explorer, reason: ''));
    final r = (await app.nextEvent(tries: 200) as EventSwapPaymentResult).result;
    await app.queryRequest(id);
    await z.connector!.poll();
    final a = (await app.nextEvent(tries: 200) as EventRequestStatus).answer;
    expect(a.state, RequestState.builtUnsent, reason: 'the history does not hold it yet');
    expect((a.swap!.provider, a.swap!.depositAddress, a.swap!.quoted), (r.provider, r.depositAddress, r.quoted));
    expect(r.quoted, '7.18');
    z.dispose();
    app.close();
  });

  test('a session refuses a relay that is no https URL', () {
    for (final bad in ['', 'ohttp.example', 'https://o.example/?a']) {
      expect(() => ZeconnectSession(hello: hello, secrets: Secrets(), ohttpRelay: bad), throwsArgumentError, reason: bad);
    }
  });

  test('the mailbox traffic takes the route of the client the wallet makes, one client per connection', () async {
    final made = <_RouteClient>[];
    ZeconnectSession routed(Secrets s, {bool refuse = false}) => ZeconnectSession(
          hello: hello,
          secrets: s,
          ledger: Ledger(),
          httpClient: () {
            final c = _RouteClient(refuse: refuse);
            made.add(c);
            return c;
          },
        );

    // the wallet's client carries the whole pairing
    final s = Secrets();
    final z = routed(s);
    await paired(z);
    expect(made, hasLength(1));
    expect(made.single.sent, greaterThan(0));
    expect(made.single.closed, isFalse);

    // closing the connection closes its client; reopening makes a fresh one
    z.close();
    expect(made.single.closed, isTrue);
    await z.ensureOpen();
    expect(z.connector!.phase, WalletPhase.paired);
    expect(made, hasLength(2));
    await z.connector!.poll();
    expect(made.last.sent, greaterThan(0), reason: 'the reopened connection reads through its own client');
    z.dispose();

    // a route that carries nothing: the pairing never reaches the mailbox
    made.clear();
    final cut = routed(Secrets(), refuse: true);
    final app = TestApp(server.route, wallClock);
    expect(await cut.pair(await app.offer()), isA<Deferred<String>>(), reason: 'unreachable, kept for the next poll');
    expect(made.single.sent, greaterThan(0), reason: 'the request went to the refusing route, not around it');
    expect(await app.acceptMsg1(), isFalse);
    cut.dispose();
    app.close();
  });

  test('a network the hello refuses opens nothing; the library being absent says so', () async {
    final z = session(Secrets(), network: 'regtest');
    await z.ensureOpen();
    expect(z.connector, isNull);
    expect(z.unavailable?.kind, SessionUnavailableKind.network);
    z.dispose();

    final noLib = ZeconnectSession(hello: hello, secrets: Secrets(), ledger: Ledger(), libraryLoaded: () => false);
    await noLib.ensureOpen();
    expect(noLib.unavailable?.kind, SessionUnavailableKind.noLibrary);
    noLib.dispose();

    final ok = session(Secrets());
    await ok.ensureOpen();
    expect(ok.connector, isNotNull);
    expect(ok.unavailable, isNull);
    ok.dispose();
  });

  test('a hello that sets queries without a ledger is refused at open; without queries it opens', () async {
    final bad = ZeconnectSession(hello: hello, secrets: Secrets());
    await expectLater(bad.ensureOpen(), throwsStateError);
    bad.dispose();
    final fine = ZeconnectSession(hello: () => hello(queries: false), secrets: Secrets());
    await fine.ensureOpen();
    expect(fine.connector, isNotNull);
    fine.dispose();
  });

  test('pairing on a session that cannot open is refused with the reason, for each reason', () async {
    for (final (z, kind) in [
      (session(Secrets(), network: 'regtest'), SessionUnavailableKind.network),
      (session(Secrets(), network: ''), SessionUnavailableKind.network),
      (
        ZeconnectSession(hello: hello, secrets: Secrets(), ledger: Ledger(), libraryLoaded: () => false),
        SessionUnavailableKind.noLibrary
      ),
    ]) {
      final o = await z.pair('zeconnect1:anything');
      expect(((o as Refused).cause as SessionUnavailable).kind, kind);
      z.dispose();
    }
    // A ledger with a hello that does not declare queries is fine.
    final quiet = ZeconnectSession(hello: () => hello(queries: false), secrets: Secrets(), ledger: Ledger());
    await quiet.ensureOpen();
    expect(quiet.connector, isNotNull);
    quiet.dispose();
  });

  test('with no account stored, status answers are in doubt rather than read from no history', () async {
    final s = Secrets();
    final ledger = Ledger()
      ..txs = {explorer: const HistoryTx(minedHeight: 3000000, expired: false, balanceDelta: 5)};
    var z = session(s, ledger: ledger);
    final app = await paired(z);
    final r = await request(app, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    await z.payAndAnswer(r, () async => (end: SendEnd.broadcast, txid: explorer, reason: ''));
    expect((await result(app)).status, ResultStatus.broadcast);
    z.dispose();
    s.m.remove(const SessionKeys().account);
    z = session(s, ledger: ledger);
    await z.ensureOpen();
    expect(z.account, isNull);

    Future<Event> ask(Future<Uint8List> Function() q) async {
      await q();
      Event? ev;
      for (var i = 0; i < 100 && ev == null; i++) {
        await z.connector!.poll();
        ev = await app.nextEvent(tries: 2);
      }
      return ev!;
    }

    final st = await ask(() => app.queryRequest(r)) as EventRequestStatus;
    expect(st.answer.state, RequestState.builtUnsent);
    final tx = await ask(() => app.queryTxs([txidBytes(explorer)!])) as EventTxStatus;
    expect(tx.answer.entries.single.state, TxState.unread);
    expect(ledger.asked, isEmpty, reason: 'no account: the ledger is never read');
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a saved pairing that is not base64 is reported without its text', () async {
    const marker = 'c2VjcmV0LXNlc3Npb24';
    for (final blob in ['$marker!', '{"v":4,"session":"$marker"', '$marker=']) {
      final s = Secrets()..m[const SessionKeys().connector] = blob;
      final z = session(s);
      await z.ensureOpen();
      expect(z.unavailable?.kind, SessionUnavailableKind.savedConnectionUnreadable, reason: blob);
      final cause = z.unavailable!.cause!;
      expect('$cause', allOf(isNot(contains(marker)), isNot(contains('secret-session'))), reason: blob);
      if (cause is FormatException) expect(cause.source, isNull, reason: blob);
      expect(const ZeconnectStrings().unavailable(z.unavailable!), 'The saved connection could not be read.');
      expect(s.m[const SessionKeys().connector], blob);
      z.dispose();
    }
  });

  test('a saved pairing that cannot be read is reported, not overwritten', () async {
    final s = Secrets()..m[const SessionKeys().connector] = 'AAAA';
    final z = session(s);
    await z.ensureOpen();
    expect(z.connector, isNull);
    expect(z.unavailable?.kind, SessionUnavailableKind.savedConnectionUnreadable);
    expect(s.m[const SessionKeys().connector], 'AAAA');
    z.dispose();
  });

  test('§2.2: a handed-over offer from a known package is approved without a code; otherwise codes', () async {
    const link = 'https://app.example/zeconnect/return';
    for (final (handedOver, pkg, wantHandoff) in [
      (true, 'org.example.app', true),
      (true, null, false), // the launching package is unknown (Android)
      (false, 'org.example.app', false), // scanned: no return
    ]) {
      final why = '$handedOver $pkg';
      final app = TestApp(server.route, wallClock,
          hello: const AppHello(appName: 'Test App', maxZat: 2100000000000000, returnLink: link));
      final z = session(Secrets());
      expect(await z.pair(await app.offer(), handedOver: handedOver, returnPackage: pkg), isA<Done<String>>());
      final wake = z.connector!.takeWake();
      expect(wake?.link, wantHandoff ? '$link#zeconnect1w' : null, reason: why);
      for (var i = 0; i < 100 && !await app.acceptMsg1(); i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      if (wake != null) await z.connector!.onForeground();
      await until(z, () => z.connector!.phase == WalletPhase.confirming);
      expect(z.connector!.handoff, wantHandoff, reason: why);
      expect(app.handoff, wantHandoff, reason: why);
      expect(z.returnPackage, handedOver ? pkg : null, reason: why);
      final ret = ((await z.confirm('acct-1')) as Done<HandoffReturn?>).value;
      expect(ret != null, wantHandoff, reason: why);
      if (ret != null) expect(app.confirmReturnText(ret.retText), isTrue, reason: why);
      expect(z.account, 'acct-1');
      z.dispose();
      app.close();
    }
  });

  test('a wake while paired reads at once; unpaired or locked it reads nothing', () async {
    final idle = session(Secrets());
    expect(await idle.pollOnWake(), isFalse);
    idle.dispose();

    final z = session(Secrets());
    final app = await paired(z);
    final r = await request(app, 1000);
    expect(z.connector!.requests, isEmpty);
    expect(await z.pollOnWake(), isTrue);
    expect(z.connector!.requests.map((q) => q.requestIdHex), [hexOf(r)]);

    z.pause();
    final r2 = await request(app, 1001);
    expect(await z.pollOnWake(), isFalse, reason: 'locked');
    expect(z.connector!.requests.length, 1);
    await z.openForRequests();
    for (var i = 0; i < 200 && z.connector!.requests.length < 2; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(z.connector!.requests.map((q) => q.requestIdHex), [hexOf(r), hexOf(r2)]);

    // Locked while an open is under way: the open does not resume polling.
    final opening = z.ensureOpen();
    z.pause();
    await opening;
    expect(await z.pollOnWake(), isFalse, reason: 'locked during the open');
    await z.ensureOpen();
    expect(await z.pollOnWake(), isTrue);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  for (final swap in [false, true]) {
    test('wakes from any app do not hold off signing, and one read follows it (swap: $swap)', () async {
      final clients = <_RouteClient>[];
      final z = ZeconnectSession(
          hello: hello,
          secrets: Secrets(),
          ledger: Ledger(),
          httpClient: () {
            clients.add(_RouteClient());
            return clients.last;
          });
      final app = await paired(z);
      final c = z.connector!;
      final id = swap ? await app.requestSwap(usdc) : await request(app, 1000);
      await until(z, () => c.requests.length + c.swapRequests.length == 1);
      c.stop();
      // A poll the timer began would put the first wake's read behind the
      // approval, into the send.
      await c.poll();
      final wakes = [for (var i = 0; i < 200; i++) z.pollOnWake()];
      final before = clients.last.sent;
      late int atSend, afterWakes;
      late Uint8List next;
      Future<SendResult> send() async {
        atSend = clients.last.sent;
        next = await request(app, 1001);
        wakes.addAll([for (var i = 0; i < 200; i++) z.pollOnWake()]);
        await Future<void>.delayed(const Duration(milliseconds: 100));
        afterWakes = clients.last.sent;
        return (end: SendEnd.broadcast, txid: explorer, reason: '');
      }

      final paying = swap ? z.paySwapAndAnswer(id, quoted, send, expiresAt: null) : z.payAndAnswer(id, send);
      wakes.addAll([for (var i = 0; i < 200; i++) z.pollOnWake()]);
      expect(await paying, isA<Broadcast>());
      // At most the first wake's read, begun before the approval.
      expect(atSend - before, lessThanOrEqualTo(2));
      expect(afterWakes, atSend, reason: 'nothing is read while the wallet signs');
      expect(await Future.wait(wakes), everyElement(isTrue));
      // The wake is not lost: with polling stopped, only it reads the request.
      for (var i = 0; i < 200 && c.requests.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(c.requests.single.requestIdHex, hexOf(next));
      z.dispose();
      app.close();
    });
  }

  test('one review at a time, each request shown once', () async {
    final z = session(Secrets());
    final app = await paired(z);
    final r1 = await request(app, 1000);
    final r2 = await request(app, 1001);
    await until(z, () => z.connector!.requests.length == 2);
    final first = z.nextUnsurfaced as IncomingRequest;
    expect(first.requestIdHex, hexOf(r1));
    z.reviewOpened(first.requestIdHex);
    expect(z.nextUnsurfaced, isNull, reason: 'a review is mounted');
    z.reviewClosed();
    expect((z.nextUnsurfaced as IncomingRequest).requestIdHex, hexOf(r2));
    z.markSurfaced(hexOf(r2));
    expect(z.nextUnsurfaced, isNull);
    z.dispose();
    app.close();
  });

  test('pay: broadcast, a send that throws, and a record that cannot be written', () async {
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);

    final r1 = await request(app, 1000);
    final r2 = await request(app, 1001);
    final r3 = await request(app, 1002);
    await until(z, () => z.connector!.requests.length == 3);

    final a1 = await z.payAndAnswer(r1, () async => (end: SendEnd.broadcast, txid: explorer, reason: ''));
    expect(a1, isA<Broadcast>());
    final got1 = await result(app);
    expect(got1.status, ResultStatus.broadcast);
    expect(hexOf(got1.txid), explorer);
    expect((await z.records.load())[r1]!.state, RecordState.broadcast);

    // A send that throws may have signed: in doubt.
    final a2 = await z.payAndAnswer(r2, () async => throw StateError('device off'));
    expect(a2, isA<BuiltUnsent>());
    expect((await result(app)).status, ResultStatus.builtUnsent);

    // The signing record cannot be written: nothing is sent, the proposal
    // is released, and the app hears notBuilt.
    var sent = false, released = false;
    s.failWrite = (k) => k == const SessionKeys().records;
    final a3 = await z.payAndAnswer(r3, () async {
      sent = true;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    }, release: () async => released = true);
    s.failWrite = null;
    expect((sent, released), (false, true));
    expect(a3, isA<NotBuilt>());
    final got3 = await result(app);
    expect((got3.status, got3.reason), (ResultStatus.notBuilt, 'The request could not be recorded.'));
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('swap pay: the deposit is recorded and sent with a built answer; a refused record sends notBuilt', () async {
    const usdc = SwapPaymentSpec(
        zat: 718453, asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2', label: 'Ana', expires: 0);
    const deposit = SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe');
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r1 = await app.requestSwap(usdc);
    final r2 = await app.requestSwap(usdc);
    await until(z, () => z.connector!.swapRequests.length == 2);

    // The deposit is on the record from the moment signing starts.
    RequestRecord? whileSigning;
    final a1 = await z.paySwapAndAnswer(r1, deposit, expiresAt: null, () async {
      whileSigning = (await z.records.load())[r1];
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    });
    expect(a1, isA<Broadcast>());
    expect((whileSigning!.state, whileSigning!.deposit?.depositAddress), (RecordState.signing, deposit.depositAddress));
    final ev1 = await app.nextEvent(tries: 200) as EventSwapPaymentResult;
    expect((ev1.result.status, ev1.result.depositAddress), (ResultStatus.broadcast, deposit.depositAddress));

    s.failWrite = (k) => k == const SessionKeys().records;
    final a2 = await z.paySwapAndAnswer(r2, deposit, expiresAt: null, () async => throw StateError('must not send'));
    s.failWrite = null;
    expect(a2, isA<NotBuilt>());
    final ev2 = await app.nextEvent(tries: 200) as EventSwapPaymentResult;
    expect((ev2.result.status, ev2.result.depositAddress), (ResultStatus.notBuilt, ''));
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a reason with a line break or a hidden character still reaches the app, cleaned', () async {
    final z = session(Secrets());
    final app = await paired(z);
    final r1 = await request(app, 1000);
    final r2 = await request(app, 1001);
    await until(z, () => z.connector!.requests.length == 2);
    final a1 = await z.payAndAnswer(r1, () async => throw StateError('disk\nfull'));
    expect(a1, isA<BuiltUnsent>());
    final got1 = await result(app);
    expect((got1.status, got1.reason), (ResultStatus.builtUnsent, 'The wallet stopped while sending.'));
    final a2 = await z.payAndAnswer(r2, () async => (end: SendEnd.beforeSigning, txid: null, reason: 'no\u202Efunds\u0007'));
    expect(a2, isA<NotBuilt>());
    final got2 = await result(app);
    expect((got2.status, got2.reason), (ResultStatus.notBuilt, 'no funds '));
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a swap deposit the result cannot carry is refused before anything is signed', () async {
    const usdc = SwapPaymentSpec(
        zat: 718453, asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2', label: '', expires: 0);
    final z = session(Secrets());
    final app = await paired(z);
    final bad = [
      const SwapDeposit(provider: 'near intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe'),
      const SwapDeposit(provider: 'near-intents', depositAddress: ''),
      SwapDeposit(provider: 'near-intents', depositAddress: 't1' * 65),
      const SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe', depositMemo: 'é'),
      SwapDeposit(provider: 'p' * 65, depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe'),
      SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe', reference: 'r' * 129),
    ];
    final ids = [for (final _ in bad) await app.requestSwap(usdc)];
    final good = await app.requestSwap(usdc);
    await until(z, () => z.connector!.swapRequests.length == bad.length + 1);
    for (final (i, d) in bad.indexed) {
      var sent = false, released = false;
      final a = await z.paySwapAndAnswer(ids[i], d, expiresAt: null, () async {
        sent = true;
        return (end: SendEnd.broadcast, txid: explorer, reason: '');
      }, release: () async => released = true);
      expect((sent, released), (false, true), reason: 'deposit $i');
      expect(a, isA<NotBuilt>(), reason: 'deposit $i');
      final ev = await app.nextEvent(tries: 200) as EventSwapPaymentResult;
      expect(ev.result.status, ResultStatus.notBuilt, reason: 'deposit $i');
    }
    // The longest fields the result carries still pass.
    final edge = SwapDeposit(provider: 'p' * 64, depositAddress: 'a' * 128, depositMemo: 'm' * 128, reference: 'r' * 128);
    final ok = await z.paySwapAndAnswer(good, edge, expiresAt: null, () async => (end: SendEnd.broadcast, txid: explorer, reason: ''));
    expect(ok, isA<Broadcast>());
    final ev = await app.nextEvent(tries: 200) as EventSwapPaymentResult;
    expect((ev.result.status, ev.result.depositAddress), (ResultStatus.broadcast, 'a' * 128));
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  Future<RequestStatusAnswer> status(ZeconnectSession z, TestApp app, Uint8List r) async {
    await app.queryRequest(r);
    Event? ev;
    for (var i = 0; i < 100 && ev == null; i++) {
      await z.connector!.poll();
      ev = await app.nextEvent(tries: 2);
    }
    return (ev! as EventRequestStatus).answer;
  }

  test('a record refused after the send: the app still hears it, and the request is never sent again', () async {
    final s = Secrets();
    final ledger = Ledger()..txs = {explorer: const HistoryTx(minedHeight: 0, expired: false, balanceDelta: -1000)};
    final z = session(s, ledger: ledger);
    final app = await paired(z);
    final r = await request(app, 1000);
    final other = await request(app, 1001);
    await until(z, () => z.connector!.requests.length == 2);

    var sends = 0;
    final a = await z.payAndAnswer(r, () async {
      sends++;
      // the device locks while sending: the outcome's record is refused
      s.failWrite = (k) => k == const SessionKeys().records;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    });
    s.failWrite = null;
    expect(a, isA<Broadcast>());
    final got = await result(app);
    expect((got.status, hexOf(got.txid)), (ResultStatus.broadcast, explorer));
    expect(z.connector!.requests.map((q) => q.requestIdHex), [hexOf(other)]);
    // the store still holds signing; this process reads the broadcast
    expect((await z.records.load())[r]!.state, RecordState.signing);
    final st = await status(z, app, r);
    expect((st.state, hexOf(st.txid)), (RequestState.broadcast, explorer));

    // approved again: nothing is signed, the recorded answer is repeated
    var released = false;
    final again = await z.payAndAnswer(r, () async {
      sends++;
      return (end: SendEnd.broadcast, txid: '11' * 32, reason: '');
    }, release: () async => released = true);
    expect((sends, released), (1, true));
    expect(again, isA<Broadcast>());
    expect(hexOf((again as Broadcast).txid), explorer);

    // another request still pays
    final b = await z.payAndAnswer(other, () async {
      sends++;
      return (end: SendEnd.broadcast, txid: '22' * 32, reason: '');
    });
    expect(b, isA<Broadcast>());
    expect(sends, 2);
    expect((await result(app)).status, ResultStatus.broadcast);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a request already being signed, or answered, is answered from its record and not sent', () async {
    const usdc = SwapPaymentSpec(
        zat: 718453, asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2', label: 'Ana', expires: 0);
    const deposit = SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe');
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r1 = await request(app, 1000);
    final r2 = await request(app, 1001);
    await until(z, () => z.connector!.requests.length == 2);

    // signing began earlier (a review left mid-send): in doubt, not signed again
    await z.records.put(r1, const RequestRecord(RecordState.signing));
    var sent = false, released = false;
    final a1 = await z.payAndAnswer(r1, () async {
      sent = true;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    }, release: () async => released = true);
    expect((sent, released), (false, true));
    expect(a1, isA<BuiltUnsent>());
    expect((await result(app)).status, ResultStatus.builtUnsent);

    // a recorded notBuilt is repeated rather than paid
    await z.records.put(r2, const RequestRecord(RecordState.notBuilt, reason: 'no funds'));
    final a2 = await z.payAndAnswer(r2, () async => throw StateError('must not send'));
    expect(a2, isA<NotBuilt>());
    expect((await result(app)).status, ResultStatus.notBuilt);

    // a swap whose outcome record is refused after the send: the deposit
    // still travels, and a second approval sends nothing
    final r3 = await app.requestSwap(usdc);
    await until(z, () => z.connector!.swapRequests.length == 1);
    var swapSends = 0;
    await z.paySwapAndAnswer(r3, deposit, expiresAt: null, () async {
      swapSends++;
      s.failWrite = (k) => k == const SessionKeys().records;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    });
    s.failWrite = null;
    final ev = await app.nextEvent(tries: 200) as EventSwapPaymentResult;
    expect((ev.result.status, ev.result.depositAddress), (ResultStatus.broadcast, deposit.depositAddress));
    final again = await z.paySwapAndAnswer(r3, deposit, expiresAt: null, () async {
      swapSends++;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    });
    expect(swapSends, 1);
    expect(again, isA<Broadcast>());
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('two approvals of one request at once sign it once; both read its answer', () async {
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r = await request(app, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    var sends = 0, released = 0;
    Future<Answer> approve() => z.payAndAnswer(r, () async {
          sends++;
          await Future<void>.delayed(const Duration(milliseconds: 50));
          return (end: SendEnd.broadcast, txid: explorer, reason: '');
        }, release: () async => released++);
    final both = await Future.wait([approve(), approve()]);
    expect((sends, released), (1, 1));
    expect(both.map((a) => a is Broadcast ? hexOf(a.txid) : '$a'), [explorer, explorer]);
    expect((await result(app)).status, ResultStatus.broadcast);
    // once it is done, a third approval is answered from the record
    expect(await approve(), isA<Broadcast>());
    expect(sends, 1);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  for (final concurrent in [false, true]) {
    test('a request being signed is never signed again after a restart, '
        '${concurrent ? 'with' : 'without'} another answer recorded meanwhile', () async {
      final s = Secrets();
      final z = session(s);
      final app = await paired(z);
      final a = await request(app, 1000);
      final b = await request(app, 2000);
      await until(z, () => z.connector!.requests.length == 2);
      z.pause();
      s.lag = const Duration(milliseconds: 20);
      final signing = Completer<SendResult>(); // the process stops while signing A
      var sends = 0;
      unawaited(z.payAndAnswer(a, () {
        sends++;
        return signing.future;
      }));
      if (concurrent) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
        await z.answer(b, const Declined());
      }
      for (var i = 0; i < 100 && sends == 0; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(sends, 1);
      final all = await z.records.load();
      expect(all[a]?.state, RecordState.signing);
      expect(all[b]?.state, concurrent ? RecordState.declined : isNull);
      z.dispose();

      // A restart over the same store answers A from its record.
      s.lag = Duration.zero;
      final z2 = session(s);
      await z2.openForRequests();
      z2.pause();
      expect(z2.connector!.requests.any((r) => r.requestIdHex == hexOf(a)), isFalse);
      var again = 0;
      expect(
          await z2.payAndAnswer(a, () async {
            again++;
            return (end: SendEnd.broadcast, txid: explorer, reason: '');
          }),
          isA<BuiltUnsent>());
      expect(again, 0);
      z2.dispose();
      app.close();
    }, timeout: const Timeout(Duration(minutes: 2)));
  }

  for (final swap in [false, true]) {
    test('signing began and its record is gone after a restart: never declined or not built (swap: $swap)', () async {
      final s = Secrets();
      final z = session(s);
      final app = await paired(z);
      final id = swap ? await app.requestSwap(usdc) : await request(app, 1000);
      final open = swap ? await app.requestSwap(usdc) : await request(app, 1001);
      await until(z, () => z.connector!.requests.length + z.connector!.swapRequests.length == 2);
      z.pause();
      var signed = 0;
      Future<SendResult> send() {
        signed++;
        return Completer<SendResult>().future; // the process dies in here
      }

      unawaited(swap ? z.paySwapAndAnswer(id, quoted, send, expiresAt: null) : z.payAndAnswer(id, send));
      for (var i = 0; i < 200 && signed == 0; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      expect(signed, 1);
      z.dispose();
      expect(s.m.remove(const SessionKeys().records), isNotNull);

      final z2 = session(s);
      await z2.ensureOpen();
      z2.pause();
      final c = z2.connector!;
      Future<Outcome<void>> say(Uint8List r, Answer a) => swap ? z2.answerSwap(r, a) : z2.answer(r, a);
      if (swap) {
        expect(c.swapRequests.map((r) => r.requestIdHex), [hexOf(id), hexOf(open)]);
        expect(z2.nextUnsurfaced, isA<IncomingSwapRequest>().having((r) => r.requestIdHex, 'id', hexOf(open)));
        for (final a in const [Declined(), NotBuilt('no')]) {
          final o = await say(id, a);
          expect(o, isA<Refused<void>>().having((o) => (o.cause as SigningRefused).bar, 'bar', SigningBar.begun));
        }
        expect((await z2.records.load())[id], isNull);
        expect(await app.nextEvent(tries: 5), isNull);
      } else {
        expect((await result(app)).status, ResultStatus.builtUnsent);
      }
      // A request nobody signed is still the person's to decline.
      expect(await say(open, const Declined()), isA<Done<void>>());
      final ev = await app.nextEvent(tries: 200);
      expect(swap ? (ev! as EventSwapPaymentResult).result.status : (ev! as EventPaymentResult).result.status,
          ResultStatus.declined);
      // Ending the pairing tells the app of the doubt.
      expect(await z2.disconnect(), isA<Done<void>>());
      if (swap) {
        final last = (await app.nextEvent(tries: 200))! as EventSwapPaymentResult;
        expect((last.result.status, last.result.depositAddress), (ResultStatus.builtUnsent, 'unknown'));
      }
      z2.dispose();
      app.close();
    }, timeout: const Timeout(Duration(minutes: 2)));

    test('signing began and a record says what came of it: that is sent, whatever is answered (swap: $swap)', () async {
      final s = Secrets();
      final z = session(s);
      final app = await paired(z);
      final id = swap ? await app.requestSwap(usdc) : await request(app, 1000);
      await until(z, () => z.connector!.requests.length + z.connector!.swapRequests.length == 1);
      z.pause();
      expect(await z.connector!.markSigning(id), isA<Done<void>>());
      await z.records.put(id, const RequestRecord(RecordState.notBuilt, reason: 'nothing signed'));
      expect(swap ? await z.answerSwap(id, const Declined()) : await z.answer(id, const Declined()), isA<Done<void>>());
      final ev = await app.nextEvent(tries: 200);
      expect(swap ? (ev! as EventSwapPaymentResult).result.status : (ev! as EventPaymentResult).result.status,
          ResultStatus.notBuilt);
      z.dispose();
      app.close();
    }, timeout: const Timeout(Duration(minutes: 2)));
  }

  for (final left in [-1, 0, 1]) {
    test('a swap quote with $left s left once the gate has passed is ${left > 0 ? 'paid' : 'not signed'}', () async {
      final s = Secrets();
      final z = session(s);
      final app = await paired(z);
      final id = await app.requestSwap(usdc);
      await until(z, () => z.connector!.swapRequests.length == 1);
      z.pause();
      final end = wallClock() + 600;
      // The clock moves on while the approval waits for the store.
      s.lag = const Duration(milliseconds: 20);
      var (sends, released) = (0, 0);
      final paying = z.paySwapAndAnswer(id, quoted, () async {
        sends++;
        return (end: SendEnd.broadcast, txid: explorer, reason: '');
      }, expiresAt: DateTime.fromMillisecondsSinceEpoch(end * 1000), release: () async => released++);
      clockAt = end - left;
      addTearDown(() => clockAt = null);
      final a = await paying;
      clockAt = null;
      s.lag = Duration.zero;
      final ok = left > 0;
      expect((sends, released), ok ? (1, 0) : (0, 1));
      expect(a, ok ? isA<Broadcast>() : isA<NotBuilt>().having((a) => a.reason, 'reason', quoteExpiredReason));
      expect((await z.records.load())[id]!.state, ok ? RecordState.broadcast : RecordState.notBuilt);
      final ev = (await app.nextEvent(tries: 200))! as EventSwapPaymentResult;
      expect((ev.result.status, ev.result.depositAddress),
          ok ? (ResultStatus.broadcast, quoted.depositAddress) : (ResultStatus.notBuilt, ''));
      z.dispose();
      app.close();
    }, timeout: const Timeout(Duration(minutes: 2)));
  }

  test('an unreadable store: nothing is signed and the app hears in doubt', () async {
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r = await request(app, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    // signing had begun before the store became unreadable
    await z.records.put(r, const RequestRecord(RecordState.signing));
    s.failRead = (k) => k == const SessionKeys().records;
    var sent = false, released = false;
    final a = await z.payAndAnswer(r, () async {
      sent = true;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    }, release: () async => released = true);
    s.failRead = null;
    expect((sent, released), (false, true));
    expect(a, isA<BuiltUnsent>());
    final got = await result(app);
    expect((got.status, got.reason), (ResultStatus.builtUnsent, 'The wallet could not read its records.'));
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a swap approved while the store is unreadable stays queued and pays once it reads', () async {
    const usdc = SwapPaymentSpec(
        zat: 718453, asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2', label: 'Ana', expires: 0);
    const deposit = SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe');
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r = await app.requestSwap(usdc);
    await until(z, () => z.connector!.swapRequests.length == 1);
    var sends = 0;
    Future<SendResult> pay() async {
      sends++;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    }
    s.failRead = (k) => k == const SessionKeys().records;
    var released = 0;
    Future<void> release() async => released++;
    await expectLater(z.paySwapAndAnswer(r, deposit, pay, expiresAt: null, release: release), throwsA(isA<RecordsUnreadable>()));
    // two approvals at once: both refused, both proposals released
    await expectLater(
        Future.wait([
          z.paySwapAndAnswer(r, deposit, pay, expiresAt: null, release: release),
          z.paySwapAndAnswer(r, deposit, pay, expiresAt: null, release: release),
        ]),
        throwsA(isA<RecordsUnreadable>()));
    await Future<void>.delayed(const Duration(milliseconds: 50));
    s.failRead = null;
    expect((sends, released), (0, 3));
    expect(z.connector!.swapRequests, hasLength(1));
    expect(await app.nextEvent(tries: 20), isNull);
    // the store reads again: the next approval pays
    expect(await z.paySwapAndAnswer(r, deposit, pay, expiresAt: null), isA<Broadcast>());
    expect(sends, 1);
    final ev = await app.nextEvent(tries: 200) as EventSwapPaymentResult;
    expect((ev.result.status, ev.result.depositAddress), (ResultStatus.broadcast, deposit.depositAddress));
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a built swap record without its deposit is not answered with another', () async {
    const usdc = SwapPaymentSpec(
        zat: 718453, asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2', label: 'Ana', expires: 0);
    const fresh = SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe');
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r = await app.requestSwap(usdc);
    await until(z, () => z.connector!.swapRequests.length == 1);
    await z.records.put(r, RequestRecord(RecordState.broadcast, txid: explorer));
    var sent = false;
    final a = await z.paySwapAndAnswer(r, fresh, expiresAt: null, () async {
      sent = true;
      return (end: SendEnd.broadcast, txid: explorer, reason: '');
    });
    expect((sent, a is Broadcast), (false, true));
    // left queued for the person, as a restart leaves it
    expect(z.connector!.swapRequests, hasLength(1));
    expect(await app.nextEvent(tries: 20), isNull);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a notBuilt sent unrecorded reads notBuilt to a status query in this process', () async {
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r = await request(app, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    s.failWrite = (k) => k == const SessionKeys().records;
    await z.payAndAnswer(r, () async => throw StateError('must not send'));
    s.failWrite = null;
    expect((await result(app)).status, ResultStatus.notBuilt);
    await app.queryRequest(r);
    Event? ev;
    for (var i = 0; i < 100 && ev == null; i++) {
      await z.connector!.poll();
      ev = await app.nextEvent(tries: 2);
    }
    expect((ev! as EventRequestStatus).answer.state, RequestState.notBuilt);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a restart answers what was decided and leaves the undecided for the person', () async {
    final s = Secrets();
    var z = session(s);
    final app = await paired(z);
    expect(s.m[const SessionKeys().account], 'acct-1');

    final r1 = await request(app, 1000); // signing, then the process died
    final r3 = await request(app, 1002); // broadcast recorded, not sent
    final r4 = await request(app, 1003); // nothing decided
    await until(z, () => z.connector!.requests.length == 3);
    await z.records.put(r1, const RequestRecord(RecordState.signing));
    await z.records.put(r3, const RequestRecord(RecordState.broadcast, txid: explorer));
    z.dispose();

    z = session(s);
    await z.ensureOpen();
    expect(z.account, 'acct-1');
    final got = <String, PaymentResult>{};
    for (var i = 0; i < 2; i++) {
      final res = await result(app);
      got[hexOf(res.requestId)] = res;
    }
    expect(got[hexOf(r1)]!.status, ResultStatus.builtUnsent);
    expect(got[hexOf(r1)]!.txid.every((b) => b == 0), isTrue);
    expect(got[hexOf(r3)]!.status, ResultStatus.broadcast);
    expect(hexOf(got[hexOf(r3)]!.txid), explorer);
    expect(z.connector!.requests.map((r) => r.requestIdHex), [hexOf(r4)]);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('status queries read the record and the ledger of the paired account', () async {
    final ledger = Ledger();
    final z = session(Secrets(), ledger: ledger);
    final app = await paired(z);
    final r1 = await request(app, 1000);
    final r2 = await request(app, 1001);
    await until(z, () => z.connector!.requests.length == 2);
    await z.answer(r1, const Declined());
    expect((await result(app)).status, ResultStatus.declined);
    await z.payAndAnswer(r2, () async => (end: SendEnd.broadcast, txid: explorer, reason: ''));
    expect((await result(app)).status, ResultStatus.broadcast);
    ledger.txs = {explorer: const HistoryTx(minedHeight: 3000000, expired: false, balanceDelta: -1001)};

    Future<Event> ask(Future<Uint8List> Function() q) async {
      await q();
      Event? ev;
      for (var i = 0; i < 100 && ev == null; i++) {
        await z.connector!.poll();
        ev = await app.nextEvent(tries: 2);
      }
      return ev!;
    }

    final s1 = await ask(() => app.queryRequest(r1)) as EventRequestStatus;
    expect(s1.answer.state, RequestState.declined);
    final s2 = await ask(() => app.queryRequest(r2)) as EventRequestStatus;
    expect((s2.answer.state, s2.answer.height), (RequestState.mined, 3000000));
    expect(ledger.asked, everyElement('acct-1'));

    final unknown = Uint8List(32)..[0] = 7;
    final t = await ask(() => app.queryTxs([txidBytes(explorer)!, unknown])) as EventTxStatus;
    expect(t.answer.entries.map((x) => x.state), [TxState.mined, TxState.absent]);
    ledger.scanned = false;
    final t2 = await ask(() => app.queryTxs([unknown])) as EventTxStatus;
    expect(t2.answer.entries.single.state, TxState.unread, reason: 'not scanned: never absent');
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  for (final restart in [false, true]) {
    test('a disconnect made offline is sent after a ${restart ? 'restart' : 'lock'}, then polling ends', () async {
      final s = Secrets();
      final clients = <_RouteClient>[];
      ZeconnectSession make() => ZeconnectSession(
          hello: hello,
          secrets: s,
          ledger: Ledger(),
          httpClient: () {
            clients.add(_RouteClient());
            return clients.last;
          });
      var z = make();
      final app = await paired(z);
      clients.last.refuse = true;
      expect(await z.disconnect(), isA<Deferred<void>>());
      expect(z.connector!.outboxLength, 1);
      if (restart) {
        z.dispose();
        z = make();
      } else {
        z.pause();
        clients.last.refuse = false;
      }
      await z.openForRequests();
      expect(await app.nextEvent(tries: 200), isA<EventRevoked>());
      for (var i = 0; i < 100 && z.connector!.outboxLength > 0; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(z.connector!.outboxLength, 0);
      // every poll notifies: with nothing paired and nothing to send, none runs
      var polls = 0;
      z.connector!.addListener(() => polls++);
      await Future<void>.delayed(const Duration(milliseconds: 4500));
      expect(polls, 0);
      // honest: the next pairing works, and its requests arrive by polling
      final app2 = await paired(z);
      final r = await request(app2, 7);
      for (var i = 0; i < 300 && z.connector!.requests.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      expect(z.connector!.requests.single.requestIdHex, hexOf(r));
      z.dispose();
      app.close();
      app2.close();
    }, timeout: const Timeout(Duration(minutes: 2)));
  }

  test('openForRequests with nothing paired and nothing to send does not poll', () async {
    final z = session(Secrets());
    await z.openForRequests();
    var polls = 0;
    z.connector!.addListener(() => polls++);
    await Future<void>.delayed(const Duration(milliseconds: 2500));
    expect(polls, 0);
    // the pairing screen's open polls, also after openForRequests
    await z.ensureOpen();
    await Future<void>.delayed(const Duration(milliseconds: 2500));
    expect(polls, greaterThan(0));
    z.dispose();
  });

  test('every client taken is closed, whichever read fails or whatever overtakes the open', () async {
    const keys = SessionKeys();
    for (final failing in [keys.connector, keys.account, keys.records]) {
      final made = <_RouteClient>[];
      final s = Secrets()..failRead = (k) => k == failing;
      final z = ZeconnectSession(
          hello: hello, secrets: s, ledger: Ledger(), httpClient: () => (made..add(_RouteClient())).last);
      for (var i = 0; i < 3; i++) {
        try {
          await z.ensureOpen();
        } on StateError {
          expect(failing, isNot(keys.connector), reason: 'reported as unavailable instead');
        }
      }
      expect(made.where((c) => !c.closed).length, z.connector == null ? 0 : 1, reason: failing);
      // the store reads again: the next open succeeds
      s.failRead = null;
      await z.ensureOpen();
      expect(z.connector, isNotNull);
      expect(made.where((c) => !c.closed), hasLength(1), reason: failing);
      z.dispose();
      expect(made.every((c) => c.closed), isTrue, reason: failing);
    }
    for (final (name, overtake) in [
      ('close', (ZeconnectSession z) => z.close()),
      ('dispose', (ZeconnectSession z) => z.dispose()),
    ]) {
      for (final reads in [0, 1]) {
        final made = <_RouteClient>[];
        final s = Secrets()..lag = const Duration(milliseconds: 20);
        final z = ZeconnectSession(
            hello: hello, secrets: s, ledger: Ledger(), httpClient: () => (made..add(_RouteClient())).last);
        final open = z.ensureOpen();
        await Future<void>.delayed(Duration(milliseconds: 10 + 20 * reads));
        overtake(z);
        await open;
        expect(made.map((c) => c.closed), [true], reason: '$name during read $reads');
      }
    }
  });

  test('a restored request the rules now refuse: not built when nothing is recorded, else what is', () async {
    final s = Secrets();
    var z = session(s);
    final app = await paired(z);
    final unsigned = await request(app, 1000);
    final signing = await request(app, 1001);
    final fine = await request(app, 1002);
    await until(z, () => z.connector!.requests.length == 3);
    await z.records.put(signing, const RequestRecord(RecordState.signing));
    z.dispose();
    const key = SessionKeys();
    final j = jsonDecode(utf8.decode(base64Decode(s.m[key.connector]!))) as Map<String, dynamic>;
    for (final r in (j['requests'] as List).take(2)) {
      ((r as Map)['payments'] as List).single['address'] = sapling4;
    }
    s.m[key.connector] = base64Encode(utf8.encode(jsonEncode(j)));

    z = session(s);
    await z.openForRequests();
    expect(z.connector!.requests.map((r) => r.requestIdHex), [hexOf(fine)]);
    expect((z.nextUnsurfaced! as IncomingRequest).requestIdHex, hexOf(fine));
    final a = await result(app);
    expect((hexOf(a.requestId), a.status, a.reason), (hexOf(unsigned), ResultStatus.notBuilt, refusedPayeeReason));
    final b = await result(app);
    expect((hexOf(b.requestId), b.status), (hexOf(signing), ResultStatus.builtUnsent));
    // a status query reads the answer that was sent
    await app.queryRequest(unsigned);
    final q = await app.nextEvent(tries: 200) as EventRequestStatus;
    expect(q.answer.state, RequestState.notBuilt);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a restored swap request the rules now refuse is never shown, and is answered from the record', () async {
    const usdc = SwapPaymentSpec(
        zat: 718453, asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2', label: 'Ana', expires: 0);
    const deposit = SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe');
    final s = Secrets();
    var z = session(s);
    final app = await paired(z);
    final ids = [for (var i = 0; i < 4; i++) await app.requestSwap(usdc)];
    await until(z, () => z.connector!.swapRequests.length == 4);
    // The second began signing with its deposit; the third's record lost it.
    await z.records.put(ids[1], const RequestRecord(RecordState.signing, deposit: deposit));
    await z.records.put(ids[2], const RequestRecord(RecordState.signing));
    z.dispose();
    const key = SessionKeys();
    final j = jsonDecode(utf8.decode(base64Decode(s.m[key.connector]!))) as Map<String, dynamic>;
    for (final r in (j['swapRequests'] as List).take(3)) {
      (r as Map)['recipient'] = 'has space';
    }
    s.m[key.connector] = base64Encode(utf8.encode(jsonEncode(j)));

    z = session(s);
    await z.openForRequests();
    await until(z, () => z.connector!.swapRequests.length == 2);
    final got = <String, SwapPaymentResult>{};
    for (var i = 0; i < 2; i++) {
      final r = (await app.nextEvent(tries: 200) as EventSwapPaymentResult).result;
      got[hexOf(r.requestId)] = r;
    }
    expect((got[hexOf(ids[0])]!.status, got[hexOf(ids[0])]!.reason), (ResultStatus.notBuilt, refusedSwapReason));
    expect((got[hexOf(ids[1])]!.status, got[hexOf(ids[1])]!.depositAddress),
        (ResultStatus.builtUnsent, deposit.depositAddress));
    // The third is held and not shown; the fourth is the person's.
    expect((z.nextUnsurfaced! as IncomingSwapRequest).requestIdHex, hexOf(ids[3]));
    z.markSurfaced(hexOf(ids[3]));
    expect(z.nextUnsurfaced, isNull);
    z.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a status query read as the person disconnects: waiting, then not built', () async {
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final id = await request(app, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    z.pause();
    await app.queryRequest(id);
    expect(await z.disconnect(), isA<Done<void>>());
    expect(((await app.nextEvent(tries: 200))! as EventRequestStatus).answer.state, RequestState.waiting);
    expect((await result(app)).status, ResultStatus.notBuilt);
    expect(await app.nextEvent(tries: 200), isA<EventRevoked>());
    z.dispose();
    app.close();
  });

  group('nothing of a pairing outlives it', () {
    bool kept(Secrets s, ZeconnectSession z) => s.m.containsKey(z.keys.records) || s.m.containsKey(z.keys.account);

    test('when the app ends it, before and after a restart', () async {
      for (final killed in [false, true]) {
        final s = Secrets();
        var z = session(s);
        final app = await paired(z);
        await z.answer(await requested(z, app), const Declined());
        expect(kept(s, z), isTrue);
        await app.revoke();
        final held = Map.of(s.m);
        await until(z, () => z.connector!.phase == WalletPhase.idle);
        await Future<void>.delayed(const Duration(milliseconds: 20));
        expect((kept(s, z), z.account), (false, null));
        z.dispose();
        if (killed) {
          // The process died between the end and the deletes.
          s.m.addAll({for (final k in [z.keys.records, z.keys.account]) k: held[k]!});
          z = session(s);
          await z.ensureOpen();
          expect((kept(s, z), z.account), (false, null));
          z.dispose();
        }
        app.close();
      }
    });

    test('when the store refuses the end, they stay with the pairing it still holds, and go with it', () async {
      final s = Secrets();
      final z = session(s);
      final app = await paired(z);
      final id = await requested(z, app);
      await z.answer(id, const Declined());
      s.failWrite = s.refuseDelete = (k) => k == z.keys.connector;
      for (var i = 0; i < 2; i++) {
        expect(await z.disconnect(), isA<Refused<void>>());
        expect(z.connector!.phase, WalletPhase.idle, reason: 'over in this process only');
      }
      expect((await z.records.load())[id]!.state, RecordState.declined);
      expect(s.m, contains(z.keys.account));
      s.failWrite = s.refuseDelete = null;
      await z.connector!.poll();
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(kept(s, z), isFalse);
      z.dispose();
      app.close();
    });

    for (final next in [false, true]) {
      test('a payment that ends after it records nothing${next ? ', nor in the pairing after it' : ''}', () async {
        final s = Secrets();
        final z = session(s);
        final app = await paired(z);
        final id = await requested(z, app);
        final sent = Completer<SendResult>();
        final sending = Completer<void>();
        final paying = z.payAndAnswer(id, () {
          sending.complete();
          return sent.future;
        });
        await sending.future;
        await app.revoke();
        await until(z, () => z.connector!.phase == WalletPhase.idle);
        final app2 = next ? await paired(z) : null;
        sent.complete((end: SendEnd.broadcast, txid: explorer, reason: ''));
        expect(await paying, isA<Broadcast>(), reason: 'the person sees what came of it');
        await Future<void>.delayed(const Duration(milliseconds: 20));
        expect((await z.records.load()).byId, isEmpty);
        expect((z.account, s.m[z.keys.account]), next ? ('acct-1', 'acct-1') : (null, null));
        if (app2 != null) {
          final id2 = await requested(z, app2);
          await z.answer(id2, const Declined());
          expect((await z.records.load())[id2]!.state, RecordState.declined);
        }
        z.dispose();
        app.close();
        app2?.close();
      });
    }

    test('a review approved or declined after it signs, answers and records nothing', () async {
      final s = Secrets();
      final z = session(s);
      final app = await paired(z);
      final id = await requested(z, app);
      await app.revoke();
      await until(z, () => z.connector!.phase == WalletPhase.idle);
      var (sends, released) = (0, 0);
      final a = await z.payAndAnswer(id, () async {
        sends++;
        return (end: SendEnd.broadcast, txid: explorer, reason: '');
      }, release: () async => released++);
      expect(((a as NotBuilt).reason, sends, released), (disconnectedReason, 0, 1));
      expect(await z.answer(id, const Declined()), isA<Refused<void>>());
      expect(kept(s, z), isFalse);
      z.dispose();
      app.close();
    });
  });

  test('records past the bound: a recent request reads as answered, a signed one always', () async {
    final s = Secrets();
    final z = session(s, ledger: Ledger()..txs = {explorer: const HistoryTx(minedHeight: 5, expired: false, balanceDelta: -9)});
    final app = await paired(z);
    final paid = await requested(z, app);
    await z.payAndAnswer(paid, () async => (end: SendEnd.broadcast, txid: explorer, reason: ''));
    await result(app);
    // 2048 requests ended unsigned since.
    final all = await z.records.load();
    for (var i = 0; i < RequestRecords.unsignedKept; i++) {
      all.byId[i.toRadixString(16).padLeft(32, '0')] = const RequestRecord(RecordState.notBuilt, reason: 'x');
    }
    s.m[z.keys.records] = all.encode();
    for (var i = 0; i < 3; i++) {
      await app.request([PaymentSpec(address: orchardUa2, amountZat: 1 + i, label: null)], expires: 1);
    }
    final last = await requested(z, app);
    await until(z, () => z.connector!.requests.length == 1);
    await z.answer(last, const Declined());
    final now = await z.records.load();
    expect(now.byId, hasLength(RequestRecords.unsignedKept + 1));
    for (var i = 0; i < 4; i++) {
      await result(app);
    }
    for (final (id, state) in [(last, RequestState.declined), (paid, RequestState.mined)]) {
      await app.queryRequest(id);
      await z.connector!.poll();
      expect((await app.nextEvent(tries: 200) as EventRequestStatus).answer.state, state);
    }
    z.dispose();
    app.close();
  });

  test('disconnect forgets the account and every record', () async {
    final s = Secrets();
    final z = session(s);
    final app = await paired(z);
    final r = await request(app, 1000);
    await until(z, () => z.connector!.requests.length == 1);
    await z.answer(r, const Declined());
    expect(s.m.containsKey(const SessionKeys().records), isTrue);
    await z.disconnect();
    expect(s.m.containsKey(const SessionKeys().records), isFalse);
    expect(s.m.containsKey(const SessionKeys().account), isFalse);
    expect(z.account, isNull);
    z.dispose();
    app.close();
  });
}

/// A client on the real network that counts what it sends, or refuses
/// every request as a route that is down would.
class _RouteClient extends http.BaseClient {
  _RouteClient({this.refuse = false});
  bool refuse;
  final http.Client _inner = http.Client();
  int sent = 0;
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    sent++;
    if (refuse) throw http.ClientException('route down', request.url);
    return _inner.send(request);
  }

  @override
  void close() {
    closed = true;
    _inner.close();
  }
}

const _ownRelay = 'https://ohttp.wallet.example';

/// A relay open to any gateway, at [_ownRelay]: POST /{origin} goes to that
/// origin's gateway, and GET to its key. Every request's URL is kept in
/// [urls]. The answer names no URL of its own: the directory's is the
/// relay's business, and an answer from another URL is a redirect.
class _OpenRelayClient extends http.BaseClient {
  _OpenRelayClient(this.urls);
  final List<String> urls;
  final _real = http.Client();

  @override
  Future<http.StreamedResponse> send(http.BaseRequest r) async {
    urls.add('${r.url}');
    final own = '${r.url}'.startsWith('$_ownRelay/');
    final url = own ? Uri.parse('${'${r.url}'.substring(_ownRelay.length + 1)}/.well-known/ohttp-gateway') : r.url;
    final a = await _real.send(http.Request(r.method, url)
      ..headers.addAll(r.headers)
      ..bodyBytes = (r as http.Request).bodyBytes);
    return http.StreamedResponse(a.stream, a.statusCode, headers: a.headers);
  }

  @override
  void close() => _real.close();
}
