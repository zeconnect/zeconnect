// WalletConnector against the real zeconnect-mailbox and the real core,
// with the app side played through the same binding.
//
//   (cd ../../ffi && cargo build --features dev-relay)
//   (cd ../../mailbox && cargo build --bin zeconnect-mailbox --bin zeconnect-ohttp-relay)
//   flutter test
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart';
import 'package:zeconnect_wallet/src/mailbox.dart';
import 'package:zeconnect_wallet/src/state.dart';
import 'package:zeconnect_wallet/testing.dart' show TestApp, TestMailbox;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'support.dart';

const port = int.fromEnvironment('ZECONNECT_TEST_PORT', defaultValue: 18795);

/// Throws once, on the first write whose decoded state [crashWhen] accepts.
class CrashingStore extends MemoryWalletStore {
  bool Function(WalletState)? crashWhen;
  @override
  Future<void> write(Uint8List b) async {
    final w = crashWhen;
    if (w != null && w(WalletState.decode(b))) {
      crashWhen = null;
      throw StateError('process died');
    }
    return super.write(b);
  }
}

void main() {
  late TestMailbox server;
  var now = 1800000000;

  setUpAll(() async {
    loadHostLibrary();
    server = await startMailbox(port);
  });
  tearDownAll(() => server.kill());

  WalletConnector connector(
    WalletStore store, {
    bool multi = true,
    Network network = Network.test,
    SwitchableClient? client,
    bool queries = true,
    int maxPayments = 0,
    bool swaps = false,
    bool handoffReturn = false,
    RequestStatusHandler? requestStatus,
    TxStatusHandler? txStatus,
    Duration pollEvery = const Duration(hours: 1),
  }) =>
      WalletConnector(
        wallet: WalletHello(
            walletName: 'Kit Wallet',
            network: network,
            multiRecipient: multi,
            nu63: true,
            queries: queries,
            maxPayments: maxPayments,
            swaps: swaps,
            handoffReturn: handoffReturn),
        store: store,
        mailboxFactory: client?.wrap,
        clock: () => now,
        pollEvery: pollEvery,
        requestStatus: !queries
            ? null
            : requestStatus ?? (_) async => const RequestReport(RequestState.unknown),
        txStatus: !queries
            ? null
            : txStatus ?? (ids) async => [for (final _ in ids) TxReport.unread],
      );

  Future<(WalletConnector, AppDriver, MemoryWalletStore)> paired({
    bool multi = true,
    Network network = Network.test,
    SwitchableClient? client,
    MemoryWalletStore? store,
    bool queries = true,
    int maxPayments = 0,
    bool swaps = false,
    RequestStatusHandler? requestStatus,
    TxStatusHandler? txStatus,
    Duration pollEvery = const Duration(hours: 1),
  }) async {
    final st = store ?? MemoryWalletStore();
    final w = connector(st,
        multi: multi,
        network: network,
        client: client,
        queries: queries,
        maxPayments: maxPayments,
        swaps: swaps,
        requestStatus: requestStatus,
        txStatus: txStatus,
        pollEvery: pollEvery);
    expect(await w.open(), isA<Done<void>>());
    final app = AppDriver(server.route, () => now);
    final text = await app.offer();
    final o = await w.pairFromOfferText(text);
    expect((o as Done<String>).value, 'Test App');
    expect(w.phase, WalletPhase.handshaking);
    expect(await app.acceptMsg1(), isTrue);
    expect(await w.poll(), isA<Done<void>>());
    expect(w.phase, WalletPhase.confirming);
    expect(await w.confirm(), isA<Done<void>>());
    expect(w.phase, WalletPhase.paired);
    return (w, app, st);
  }

  Future<IncomingRequest> nextRequest(WalletConnector w) async {
    for (var i = 0; i < 40 && w.requests.isEmpty; i++) {
      await w.poll();
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    return w.requests.first;
  }

  /// Polls the wallet until the app sees the next event.
  Future<Event> answerOf(WalletConnector w, AppDriver app) async {
    for (var i = 0; i < 40; i++) {
      await w.poll();
      final ev = await app.nextEvent(tries: 2);
      if (ev != null) return ev;
    }
    throw StateError('no answer');
  }

  Uint8List bytes(int n, int v) => Uint8List.fromList(List.filled(n, v));

  test('any number of wakes: one read waits, and never ahead of an answer or a disconnect', () async {
    for (final end in [false, true]) {
      final sw = SwitchableClient();
      final (w, app, _) = await paired(client: sw);
      await app.request([const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      final r = await nextRequest(w);
      await w.poll();
      // A read is under way as the wakes arrive, some before the person's
      // action and some after it.
      final gate = sw.getGate = Completer<void>();
      final started = (sw.getStarted = Completer<void>()).future;
      final running = w.onForeground();
      await started;
      final wakes = [for (var i = 0; i < 200; i++) w.onForeground()];
      final before = sw.gets;
      var getsAtEnd = 0;
      final act = (end ? w.revoke() : w.answer(r.requestId, const Declined())).whenComplete(() => getsAtEnd = sw.gets);
      wakes.addAll([for (var i = 0; i < 200; i++) w.onForeground()]);
      final next = end
          ? null
          : await app.request([const PaymentSpec(address: orchardUa2, amountZat: 1001, label: null)]);
      sw.getGate = null;
      gate.complete();
      expect(await act, isA<Done<void>>());
      // Declining reads nothing first; a disconnect makes its own last read.
      if (!end) expect(getsAtEnd - before, 0);
      await running;
      await Future.wait(wakes);
      if (end) {
        expect(sw.gets, getsAtEnd, reason: 'over: the read that waited finds no session');
      } else {
        expect(sw.gets - before, lessThanOrEqualTo(3), reason: '400 wakes, one read of the frame and the id after it');
        expect(w.requests.single.requestIdHex, hexOf(next!), reason: 'the wake read what was just stored');
      }
      w.dispose();
      app.close();
    }
  });

  test('a wake before the connector is open does not end wakes', () async {
    final w = connector(MemoryWalletStore());
    expect(await w.onForeground(), isA<Refused<void>>());
    expect(await w.open(), isA<Done<void>>());
    expect(await w.onForeground(), isA<Done<void>>());
    w.dispose();
  });

  test('the timer polls one round at a time: an answer waits for at most the round under way', () async {
    final sw = SwitchableClient();
    final (w, app, _) = await paired(client: sw, pollEvery: const Duration(milliseconds: 100));
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
    await nextRequest(w);
    // Each GET takes 0.5 s, so every round outlasts several ticks.
    sw.getDelay = const Duration(milliseconds: 500);
    w.start();
    await Future<void>.delayed(const Duration(seconds: 3));
    final took = Stopwatch()..start();
    final o = await w.answer(id, const Declined());
    took.stop();
    w.stop();
    expect(o, isA<Done<void>>());
    expect(took.elapsed, lessThan(const Duration(seconds: 3)), reason: 'ticks are not queued behind slow rounds');
    w.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('the timer alone reads a request the app sends, round after round', () async {
    final (w, app, _) = await paired(pollEvery: const Duration(milliseconds: 50));
    w.start();
    for (var n = 1; n <= 2; n++) {
      await app.request([PaymentSpec(address: orchardUa2, amountZat: 1000 + n, label: null)]);
      for (var i = 0; i < 200 && w.requests.length < n; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      expect(w.requests, hasLength(n));
    }
    w.stop();
    w.dispose();
    app.close();
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a later offer for the same relay with another route gets a new mailbox client', () async {
    final routes = <MailboxRoute>[];
    final w = WalletConnector(
      wallet: const WalletHello(
          walletName: 'Kit Wallet', network: Network.test, multiRecipient: true, nu63: true, queries: false, maxPayments: 0, swaps: false, handoffReturn: false),
      store: MemoryWalletStore(),
      mailboxFactory: (route, client) {
        routes.add(route);
        return Mailbox(route, client: client);
      },
      clock: () => now,
      pollEvery: const Duration(hours: 1),
    );
    await w.open();
    final r = server.route;
    final other = MailboxRoute(relay: r.relay, ohttpRelay: '${r.ohttpRelay}alt', keysHash: r.keysHash);
    final rehashed = MailboxRoute(relay: r.relay, ohttpRelay: r.ohttpRelay, keysHash: Uint8List(32));
    for (final route in [r, r, other, rehashed]) {
      await w.pairFromOfferText(AppPairing.create(route, testApp, now, 300).offer().text);
      await w.poll();
      await w.reject();
      expect(w.phase, WalletPhase.idle);
    }
    expect([for (final x in routes) (x.ohttpRelay, x.keysHash[0])],
        [(r.ohttpRelay, r.keysHash[0]), (other.ohttpRelay, r.keysHash[0]), (r.ohttpRelay, 0)],
        reason: 'the same route twice reuses one client; each changed route gets its own');
  });

  test('pairing: offer name, then equal codes on both sides', () async {
    final st = MemoryWalletStore();
    final w = connector(st);
    await w.open();
    final app = AppDriver(server.route, () => now);
    await w.pairFromOfferText(await app.offer());
    expect(w.offerAppName, 'Test App');
    expect(w.confirmationCode, isNull);
    await app.acceptMsg1();
    await w.poll();
    expect(w.phase, WalletPhase.confirming);
    expect(w.confirmationCode, matches(RegExp(r'^\d{6}$')));
    expect(w.confirmationCode, app.code);
    expect(w.app, testApp);
    expect(app.wallet!.walletName, 'Kit Wallet');
    expect(app.wallet!.multiRecipient, isTrue);
    await w.confirm();
    expect(w.epoch, 0);
  });

  test('nothing is persisted before confirm; reject revokes at the app', () async {
    final st = MemoryWalletStore();
    final w = connector(st);
    await w.open();
    final app = AppDriver(server.route, () => now);
    await w.pairFromOfferText(await app.offer());
    await app.acceptMsg1();
    await w.poll();
    expect(w.phase, WalletPhase.confirming);
    expect(st.writes, 0);
    expect(st.bytes, isNull);
    expect(await w.reject(), isA<Done<void>>());
    expect(w.phase, WalletPhase.idle);
    expect(st.bytes, isNull, reason: 'the revoke frame left the outbox');
    expect(await app.nextEvent(), isA<EventRevoked>());

    // honest: confirming persists the session, and a restart restores it
    final (_, _, st2) = await paired();
    expect(st2.bytes, isNotNull);
    final again = connector(st2);
    await again.open();
    expect(again.phase, WalletPhase.paired);
  });

  /// Five requests from the app, the first four lost at the directory (a
  /// restart of its in-memory store, or retention): the fifth sits four ids
  /// past the next one. This run's wide poll has already happened.
  Future<(WalletConnector, MemoryWalletStore, Uint8List)> fifthRequestOnly() async {
    final (w, app, st) = await paired();
    expect(await w.poll(), isA<Done<void>>());
    for (var i = 0; i < 4; i++) {
      app.requestLost([PaymentSpec(address: orchardUa2, amountZat: 1000 + i, label: null)]);
    }
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 1004, label: null)]);
    return (w, st, id);
  }

  test('after four lost frames, the first poll of a run reaches the fifth', () async {
    final (_, st, id) = await fifthRequestOnly();
    final w2 = connector(st);
    expect(await w2.open(), isA<Done<void>>());
    expect(await w2.poll(), isA<Done<void>>());
    expect(w2.requests.single.requestId, id);
  });

  test('after four lost frames, a running wallet reaches the fifth within 30 minutes', () async {
    final (w, _, id) = await fifthRequestOnly();
    expect(await w.poll(), isA<Done<void>>());
    expect(w.requests, isEmpty, reason: 'four ids past the next: not on a short poll');
    now += 1799;
    expect(await w.poll(), isA<Done<void>>());
    expect(w.requests, isEmpty);
    now += 1;
    expect(await w.poll(), isA<Done<void>>());
    expect(w.requests.single.requestId, id);
  });

  test('after four lost frames, offline at start: the first poll that reaches the mailbox finds the fifth',
      () async {
    final (_, st, id) = await fifthRequestOnly();
    final client = SwitchableClient();
    final w2 = connector(st, client: client);
    expect(await w2.open(), isA<Done<void>>());
    client.down = true;
    expect(await w2.poll(), isA<Deferred<void>>());
    expect(w2.requests, isEmpty);
    client.down = false;
    expect(await w2.poll(), isA<Done<void>>());
    expect(w2.requests.single.requestId, id);
  });

  test('after four lost frames, a wide poll that fails partway leaves the next poll wide', () async {
    final (_, st, id) = await fifthRequestOnly();
    final client = SwitchableClient();
    final w2 = connector(st, client: client);
    expect(await w2.open(), isA<Done<void>>());
    client.getsFailFrom = client.gets + 3; // before the fifth id
    expect(await w2.poll(), isA<Deferred<void>>());
    expect(w2.requests, isEmpty);
    client.getsFailFrom = null;
    expect(await w2.poll(), isA<Done<void>>());
    expect(w2.requests.single.requestId, id);
  });

  test('a wide poll keeps a bounded number of GETs out at once and reads every id', () async {
    final (_, st, id) = await fifthRequestOnly();
    final client = SwitchableClient()..getDelay = const Duration(milliseconds: 20);
    final w2 = connector(st, client: client);
    expect(await w2.open(), isA<Done<void>>());
    expect(await w2.poll(), isA<Done<void>>());
    expect(w2.requests.single.requestId, id);
    expect(client.maxGetsOut, greaterThan(1), reason: 'GETs in sequence');
    expect(client.maxGetsOut, WalletConnector.getsInFlight);
    expect(client.gets, greaterThan(WalletConnector.getsInFlight * 2),
        reason: 'the wide window, not one batch');
  });

  test('a GET that fails partway: earlier frames are read, later ones wait for the next poll',
      () async {
    final client = SwitchableClient();
    final (w, app, _) = await paired(client: client);
    expect(await w.poll(), isA<Done<void>>()); // this run's wide poll
    final ids = [
      for (var i = 0; i < 4; i++)
        await app.request([PaymentSpec(address: orchardUa2, amountZat: 3000 + i, label: null)])
    ];
    client.getsFailFrom = client.gets + 2; // the third id's GET
    final o = await w.poll();
    expect(o, isA<Deferred<void>>());
    expect([for (final r in w.requests) hexOf(r.requestId)], [hexOf(ids[0]), hexOf(ids[1])]);
    client.getsFailFrom = null;
    expect(await w.poll(), isA<Done<void>>());
    expect([for (final r in w.requests) hexOf(r.requestId)], [for (final i in ids) hexOf(i)]);
  });

  group('disposed while a poll is out', () {
    test('no GET starts after dispose and nothing is saved', () async {
      final (_, st, _) = await fifthRequestOnly();
      final client = SwitchableClient()
        ..getGate = Completer<void>()
        ..getStarted = Completer<void>();
      final started = client.getStarted!.future;
      final w2 = connector(st, client: client);
      expect(await w2.open(), isA<Done<void>>());
      final polling = w2.poll();
      await started;
      final writes = st.writes;
      w2.dispose();
      client.getGate!.complete();
      client.getGate = null;
      await polling;
      expect(client.gets, WalletConnector.getsInFlight, reason: 'a GET started after dispose');
      expect(st.writes, writes);
    });
  });

  test('after four lost frames, a clock set back counts as the 30 minutes passed', () async {
    final (w, _, id) = await fifthRequestOnly();
    expect(await w.poll(), isA<Done<void>>());
    expect(w.requests, isEmpty);
    now -= 1;
    expect(await w.poll(), isA<Done<void>>());
    expect(w.requests.single.requestId, id);
  });

  test('a two-payee request arrives with exact payees and survives a restart',
      () async {
    final (w, app, st) = await paired();
    final id = await app.request([
      const PaymentSpec(address: orchardUa2, amountZat: 150000, label: null),
      const PaymentSpec(address: orchardSaplingUa4, amountZat: 250000, label: null),
    ]);
    final r = await nextRequest(w);
    expect(r.requestId, id);
    expect(r.payments.map((p) => (p.address, p.amountZat)).toList(), [
      (orchardUa2, 150000),
      (orchardSaplingUa4, 250000),
    ]);
    expect(r.uri, startsWith('zcash:'));

    final w2 = connector(st);
    await w2.open();
    expect(w2.requests.single.requestIdHex, hexOf(id));
    expect(w2.requests.single.payments.length, 2);
    expect(await w2.answer(id, const Declined('later')), isA<Done<void>>());
    final ev = await app.nextEvent() as EventPaymentResult;
    expect(ev.result.status, ResultStatus.declined);
  });

  test('an answer whose id other bytes hold is dropped; the answers after it are sent', () async {
    final (w, app, st) = await paired();
    final first = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    await nextRequest(w);
    // Another sender's frame at the id the wallet's next answer goes to: the
    // first one the app polls.
    final taken = app.session!.pollIds(4).ids.first;
    final mb = Mailbox(server.route);
    await mb.put(taken, Uint8List(frameLen));
    expect(await w.answer(first, const Declined()), isA<Done<void>>());
    expect(w.outboxLength, 0);
    expect((w.lastError as MailboxException).idTaken, isTrue);
    expect(WalletState.decode((await st.read())!).outbox, isEmpty);
    // The next answer still reaches the app, past the lost one.
    final second = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 8, label: null)]);
    await nextRequest(w);
    expect(await w.answer(second, const Declined('no')), isA<Done<void>>());
    final past = app.session!.pollIds(4).ids[1];
    final ev = app.session!.receive(Fetched(id: past, frame: (await mb.get(past))!)) as EventPaymentResult;
    expect((hexOf(ev.result.requestId), ev.result.reason), (hexOf(second), 'no'));
    // An earlier attempt of the same frame at its id counts as stored.
    final same = Uint8List(frameLen)..[0] = 1;
    final id = Uint8List.fromList(List.filled(16, 9));
    await mb.put(id, same);
    await mb.put(id, same);
    mb.close();
  });

  test('each answer reaches the app: broadcast, declined, not built, built unsent', () async {
    final (w, app, _) = await paired();
    final txid = Uint8List.fromList(List.filled(32, 0xab));
    final built = Uint8List.fromList(List.filled(32, 0xcd));
    for (final (answer, status, wantTxid, reason) in [
      (Broadcast(txid), ResultStatus.broadcast, txid, ''),
      (const Declined('person said no'), ResultStatus.declined, Uint8List(32), 'person said no'),
      (const NotBuilt('insufficient funds'), ResultStatus.notBuilt, Uint8List(32), 'insufficient funds'),
      (BuiltUnsent(txid: built, reason: 'broadcast timed out'), ResultStatus.builtUnsent, built,
          'broadcast timed out'),
      (const BuiltUnsent(), ResultStatus.builtUnsent, Uint8List(32), ''),
    ]) {
      final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
      final r = await nextRequest(w);
      expect(await w.answer(r.requestId, answer), isA<Done<void>>());
      expect(w.requests, isEmpty);
      final ev = await app.nextEvent() as EventPaymentResult;
      expect(ev.result.requestId, id);
      expect(ev.result.status, status);
      expect(ev.result.txid, wantTxid);
      expect(ev.result.reason, reason);
      // a second answer to the same request is refused
      final again = await w.answer(r.requestId, const Declined());
      expect((again as Refused).cause, isA<ConnectErrorExceptionUnknownRequest>());
    }
  });

  test('a malformed answer is refused and the request stays answerable', () async {
    final (w, app, _) = await paired();
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    final r = await nextRequest(w);
    for (final bad in [
      Broadcast(Uint8List(32)), // all-zero txid
      Broadcast(Uint8List(31)),
      NotBuilt('x' * 201),
      BuiltUnsent(txid: Uint8List(31)),
      BuiltUnsent(reason: 'x' * 201),
    ]) {
      final o = await w.answer(r.requestId, bad);
      expect((o as Refused).cause, isA<ConnectErrorExceptionMalformed>(), reason: '$bad');
      expect(w.requests.single.requestIdHex, r.requestIdHex);
      expect(w.outboxLength, 0);
    }
    expect(await w.answer(r.requestId, NotBuilt('x' * 200)), isA<Done<void>>());
    expect((await app.nextEvent() as EventPaymentResult).result.reason.length, 200);
  });

  test('wallet revoke reaches the app and clears the store', () async {
    final (w, app, st) = await paired();
    expect(await w.revoke(), isA<Done<void>>());
    expect(w.phase, WalletPhase.idle);
    expect(w.ended, SessionEnd.byWallet);
    expect(st.bytes, isNull);
    expect(await app.nextEvent(), isA<EventRevoked>());
    expect(await w.revoke(), isA<Refused<void>>());
  });

  /// A wallet that knows it signed nothing.
  Future<RequestReport> nothing(Uint8List _) async => const RequestReport(RequestState.notBuilt);

  for (final stored in [0, 60]) {
    test('ending the pairing takes the same few reads with $stored more frames stored by the app', () async {
      final client = SwitchableClient();
      final (w, app, _) = await paired(client: client, requestStatus: nothing);
      final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
      await nextRequest(w);
      for (var i = 0; i < stored; i++) {
        await app.request([const PaymentSpec(address: orchardUa2, amountZat: 8, label: null)]);
      }
      final before = client.gets;
      expect(await w.revoke(), isA<Done<void>>());
      expect(client.gets - before,
          lessThanOrEqualTo(WalletConnector.shortPollWindow + (WalletConnector.lastRounds - 1) * WalletConnector.nextPollWindow));
      expect((w.phase, w.ended), (WalletPhase.idle, SessionEnd.byWallet));
      final first = (await app.nextEvent())! as EventPaymentResult;
      expect((hexOf(first.result.requestId), first.result.status), (hexOf(id), ResultStatus.notBuilt));
      Event? ev;
      var answered = 1;
      while ((ev = await app.nextEvent()) is EventPaymentResult) {
        answered++;
      }
      expect(ev, isA<EventRevoked>());
      expect(answered, stored == 0 ? 1 : 1 + WalletConnector.shortPollWindow + WalletConnector.lastRounds - 1,
          reason: 'every request that was read has its answer');
    });
  }

  test('from the call of revoke on nothing is offered or signed; what is being signed stays', () async {
    final client = SwitchableClient();
    String? signing;
    final (w, app, _) = await paired(
        client: client,
        requestStatus: (id) async =>
            hexOf(id) == signing ? const RequestReport.inDoubt() : const RequestReport(RequestState.notBuilt));
    final first = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    final open = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 8, label: null)]);
    while (w.requests.length < 2) {
      await w.poll();
    }
    signing = hexOf(first);
    expect(await w.markSigning(first), isA<Done<void>>());
    final late = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 9, label: null)]);
    final offered = <String>{};
    w.addListener(() => offered.addAll(w.requests.map((r) => r.requestIdHex)));
    client.getGate = Completer<void>();
    final started = (client.getStarted = Completer<void>()).future;
    final ending = w.revoke();
    await started;
    expect(w.requests.map((r) => r.requestIdHex), [signing]);
    expect((w.signingBar(open), w.signingBar(first)), (SigningBar.ended, SigningBar.begun));
    final mark = w.markSigning(open);
    client.getGate!.complete();
    client.getGate = null;
    expect(await ending, isA<Done<void>>());
    expect(((await mark) as Refused<void>).cause, isA<SigningRefused>().having((e) => e.bar, 'bar', SigningBar.ended));
    expect(offered, {signing});
    final got = {
      for (var i = 0; i < 2; i++)
        if (await app.nextEvent() case EventPaymentResult(:final result)) hexOf(result.requestId): result.status,
    };
    expect(got, {signing: ResultStatus.builtUnsent, hexOf(open): ResultStatus.notBuilt});
    // The waiting approval cut the read short: the request still at the
    // mailbox is answered when it was read, and never shown.
    final last = await app.nextEvent();
    expect(last is EventRevoked || last is EventPaymentResult && hexOf(last.result.requestId) == hexOf(late), isTrue);
  });

  test('a revoke that cannot be stored leaves the requests as they were', () async {
    final st = CrashingStore();
    final (w, app, _) = await paired(store: st, requestStatus: nothing);
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    await nextRequest(w);
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 8, label: null)]);
    st.crashWhen = (_) => true; // saving what the last read fetched
    expect(await w.revoke(), isA<Refused<void>>());
    expect(w.phase, WalletPhase.paired);
    expect(w.requests.first.requestIdHex, hexOf(id));
    expect(w.signingBar(id), isNull);
    expect(await w.revoke(), isA<Done<void>>());
    expect((await app.nextEvent() as EventPaymentResult).result.requestId, id);
  });

  group('a slow wide poll, as over Tor', () {
    /// A paired wallet reopened, whose first poll of the run is out with
    /// every GET held; [release] lets them go, each then taking 100 ms.
    Future<(WalletConnector, AppDriver, SwitchableClient, Future<Outcome<void>>)> polling() async {
      final (_, app, st) = await paired();
      final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)]);
      final client = SwitchableClient();
      final w = connector(st, client: client);
      expect(await w.open(), isA<Done<void>>());
      client.getDelay = const Duration(milliseconds: 100);
      final poll = w.poll();
      while (w.requests.isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      expect(w.requests.single.requestId, id);
      return (w, app, client, poll);
    }

    test('a revoke does not wait for the rest of the window', () async {
      final (w, app, client, poll) = await polling();
      expect(await w.revoke(), isA<Done<void>>());
      expect(client.gets, lessThanOrEqualTo(WalletConnector.getsInFlight * 3));
      expect(await poll, isA<Done<void>>());
      expect(await app.nextEvent(), isA<EventPaymentResult>(), reason: 'answered before the Revoke (§5.4)');
      expect(await app.nextEvent(), isA<EventRevoked>());
    });

    test('an answer does not wait either, and the next poll is wide again', () async {
      final (w, app, client, poll) = await polling();
      expect(await w.answer(w.requests.single.requestId, const Declined('no')), isA<Done<void>>());
      expect(client.gets, lessThanOrEqualTo(WalletConnector.getsInFlight * 3));
      expect(await poll, isA<Done<void>>());
      expect(await app.nextEvent(), isA<EventPaymentResult>());
      final before = client.gets;
      expect(await w.poll(), isA<Done<void>>());
      expect(client.gets - before, greaterThan(WalletConnector.getsInFlight * 2));
    });
  });

  test('app revoke ends the wallet session and drops queued requests', () async {
    final (w, app, st) = await paired();
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    await nextRequest(w);
    await app.revoke();
    for (var i = 0; i < 40 && w.phase != WalletPhase.idle; i++) {
      await w.poll();
    }
    expect(w.phase, WalletPhase.idle);
    expect(w.ended, SessionEnd.byApp);
    expect(w.requests, isEmpty);
    expect(st.bytes, isNull);
    // a new pairing is accepted afterwards
    final app2 = AppDriver(server.route, () => now);
    expect(await w.pairFromOfferText(await app2.offer()), isA<Done<String>>());
  });

  test('an expired offer is refused; the last valid second is accepted', () async {
    final app = AppDriver(server.route, () => now);
    final text = await app.offer(ttl: 300);
    final st = MemoryWalletStore();
    final w = connector(st);
    await w.open();
    now += 301;
    final o = await w.pairFromOfferText(text);
    expect((o as Refused).cause, isA<ConnectErrorExceptionExpired>());
    expect(w.phase, WalletPhase.idle);
    expect(st.writes, 0);
    now -= 1; // expiry itself is still valid (core handshake.rs: now > expiry)
    expect(await w.pairFromOfferText(text), isA<Done<String>>());
    now += 1;
  });

  test('garbage offer text is refused', () async {
    final w = connector(MemoryWalletStore());
    await w.open();
    for (final t in ['', 'zeconnect1:', 'zeconnect1:AAAA', 'zcash:abc']) {
      final o = await w.pairFromOfferText(t);
      expect(o, isA<Refused<String>>(), reason: t);
      expect(w.phase, WalletPhase.idle);
    }
  });

  test('a wallet refuses a request for another network', () async {
    final (w, app, _) = await paired();
    app.believeWalletNetwork(Network.main);
    await app.request([const PaymentSpec(address: mainOrchardSaplingUa4, amountZat: 5, label: null)]);
    for (var i = 0; i < 10 && w.lastError == null; i++) {
      await w.poll();
    }
    expect(w.lastError, isA<ConnectErrorExceptionWrongNetwork>());
    expect(w.requests, isEmpty);
    expect(w.phase, WalletPhase.paired);
    // honest: a request on the wallet's own network still goes through
    app.believeWalletNetwork(Network.test);
    await app.request([const PaymentSpec(address: orchardUa3, amountZat: 6, label: null)]);
    expect((await nextRequest(w)).payments.single.address, orchardUa3);
  });

  test('a Sapling-only payee is refused before it is sent; Orchard+Sapling is paid', () async {
    final (w, app, _) = await paired();
    for (final payees in [
      [const PaymentSpec(address: sapling4, amountZat: 1, label: null)],
      [
        const PaymentSpec(address: orchardUa2, amountZat: 1, label: null),
        const PaymentSpec(address: sapling4, amountZat: 2, label: null),
      ],
    ]) {
      expect(() => app.session!.requestPayment(payees, 0), throwsA(isA<ConnectErrorExceptionNotShielded>()));
    }
    expect(app.session!.info().pendingRequests, isEmpty);
    await app.request([const PaymentSpec(address: orchardSaplingUa4, amountZat: 3, label: null)]);
    expect((await nextRequest(w)).payments.single.address, orchardSaplingUa4);
  });

  test('a transparent payee the app allowed arrives marked, and stays marked when restored', () async {
    final (w, app, st) = await paired(queries: true);
    for (final t in [p2pkhPayee, p2shPayee]) {
      expect(() => app.session!.requestPayment([PaymentSpec(address: t, amountZat: 1, label: null)], 0),
          throwsA(isA<ConnectErrorExceptionNotShielded>()));
    }
    await app.request([
      const PaymentSpec(address: orchardUa2, amountZat: 5000, label: null, transparent: true),
      const PaymentSpec(address: p2pkhPayee, amountZat: 6000, label: 'Shop', transparent: true),
      const PaymentSpec(address: p2shPayee, amountZat: 7000, label: null, transparent: true),
    ]);
    List<(String, bool)> marks(WalletConnector c) =>
        [for (final p in c.requests.single.payments) (p.address, p.transparent)];
    const want = [(orchardUa2, false), (p2pkhPayee, true), (p2shPayee, true)];
    await nextRequest(w);
    expect(marks(w), want);
    w.dispose();
    final again = connector(st, queries: true);
    await again.open();
    expect(marks(again), want);
  });

  test('a regtest wallet pairs and is asked on regtest only', () async {
    final (w, app, _) = await paired(network: Network.regtest);
    expect(app.session!.info().wallet.network, Network.regtest);
    await app.request([
      const PaymentSpec(address: regtestOrchardUa2, amountZat: 7, label: null),
      const PaymentSpec(address: regtestOrchardSaplingUa4, amountZat: 8, label: null),
    ]);
    expect((await nextRequest(w)).payments.map((p) => p.address), [regtestOrchardUa2, regtestOrchardSaplingUa4]);
    // the app's core refuses a regtest Sapling payee (§6.2 rule 1, ZIP 219)
    expect(
        () => app.session!.requestPayment(
            [const PaymentSpec(address: regtestSapling4, amountZat: 1, label: null)], 0),
        throwsA(isA<ConnectErrorExceptionNotShielded>()));
    // and a test-network payee for this wallet
    expect(
        () => app.session!.requestPayment(
            [const PaymentSpec(address: orchardSaplingUa4, amountZat: 1, label: null)], 0),
        throwsA(isA<ConnectErrorExceptionWrongNetwork>()));
    // and the wallet's core refuses one sent by an app that believes test
    app.believeWalletNetwork(Network.test);
    await app.request([const PaymentSpec(address: orchardSaplingUa4, amountZat: 9, label: null)]);
    for (var i = 0; i < 10 && w.lastError == null; i++) {
      await w.poll();
    }
    expect(w.lastError, isA<ConnectErrorExceptionWrongNetwork>());
    expect(w.requests.length, 1);
  });

  test('an answer whose save fails is not sent until a save holds it', () async {
    final st = CrashingStore();
    final (w, app, _) = await paired(store: st);
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 9, label: null)]);
    final r = await nextRequest(w);
    st.crashWhen = (s) => s.outbox.isNotEmpty;
    expect(await w.answer(r.requestId, const Declined('no')), isA<Refused<void>>());
    // nothing reached the mailbox, and the store does not hold the answer
    expect(await app.nextEvent(tries: 2), isNull);
    expect(WalletState.decode(st.bytes!).outbox, isEmpty);
    // the next round saves the answer, then sends it once
    expect(await w.poll(), isA<Done<void>>());
    expect((await app.nextEvent() as EventPaymentResult).result.reason, 'no');
    expect(await app.nextEvent(tries: 2), isNull);
    expect(WalletState.decode(st.bytes!).outbox, isEmpty);
  });

  test('a poll whose save fails sends no unsaved frame', () async {
    final st = CrashingStore();
    final (w, app, _) = await paired(store: st);
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 9, label: null)]);
    final r = await nextRequest(w);
    st.crashWhen = (s) => s.outbox.isNotEmpty;
    expect(await w.answer(r.requestId, const Declined('no')), isA<Refused<void>>());
    st.crashWhen = (s) => true; // the poll's own save fails as well
    expect(await w.poll(), isA<Refused<void>>());
    expect(await app.nextEvent(tries: 2), isNull, reason: 'unsaved frame sent');
  });

  test('a crash after GET and before the session is saved loses nothing', () async {
    final st = CrashingStore();
    final (w, app, _) = await paired(store: st);
    final id = await app.request([
      const PaymentSpec(address: orchardUa2, amountZat: 11, label: null),
      const PaymentSpec(address: orchardSaplingUa4, amountZat: 12, label: null),
    ]);
    st.crashWhen = (s) => s.requests.isNotEmpty;
    final o = await w.poll();
    expect((o as Refused).cause, isA<StateError>());
    // the frame is in the persisted inbox, and deleted at the mailbox
    final saved = WalletState.decode(st.bytes!);
    expect(saved.inbox.length, 1);
    expect(saved.requests, isEmpty);
    expect(saved.deletes, isEmpty);
    expect(await Mailbox(server.route).get(saved.inbox.single.id), isNull);
    w.dispose();

    final w2 = connector(st);
    await w2.open();
    final r = await nextRequest(w2);
    expect(r.requestId, id);
    expect(r.payments.map((p) => p.amountZat).toList(), [11, 12]);
    expect(WalletState.decode(st.bytes!).inbox, isEmpty);
    await w2.answer(r.requestId, Broadcast(Uint8List.fromList(List.filled(32, 1))));
    expect((await app.nextEvent() as EventPaymentResult).result.requestId, id);
  });

  test('a crash before the fetched frame is saved: still at the mailbox, fetched again, one request',
      () async {
    final st = CrashingStore();
    final (w, app, _) = await paired(store: st);
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 13, label: null)]);
    st.crashWhen = (s) => s.inbox.isNotEmpty;
    expect((await w.poll() as Refused).cause, isA<StateError>());
    final saved = WalletState.decode(st.bytes!);
    expect(saved.inbox, isEmpty);
    expect(saved.deletes, isEmpty);
    w.dispose();
    final w2 = connector(st);
    await w2.open();
    final r = await nextRequest(w2);
    expect(r.requestId, id);
    for (var i = 0; i < 3; i++) {
      await w2.poll();
    }
    expect(w2.requests.length, 1, reason: 'one request, not two');
    expect(w2.pendingDeletes, 0);
    expect(WalletState.decode(st.bytes!).deletes, isEmpty);
  });

  test('a GET whose answer is lost after the server sent it loses nothing', () async {
    final client = SwitchableClient();
    final (w, app, st) = await paired(client: client);
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 14, label: null)]);
    final deletesBefore = client.deletesSent;
    client.loseNextFrameAnswer = true;
    final o = await w.poll();
    expect(o, isA<Deferred<void>>());
    expect((o as Deferred).cause.what, 'GET');
    expect(w.requests, isEmpty);
    final r = await nextRequest(w);
    expect(r.requestId, id);
    for (var i = 0; i < 3; i++) {
      await w.poll();
    }
    expect(w.requests.length, 1);
    expect(client.deletesSent, deletesBefore + 1, reason: 'the request frame, deleted once');
    expect(WalletState.decode(st.bytes!).deletes, isEmpty);
    // the request frame is gone from the mailbox: the next request is the only frame the app adds
    await w.answer(r.requestId, const Declined());
    expect((await app.nextEvent() as EventPaymentResult).result.requestId, id);
  });

  test('a crash between saving the frame and its DELETE: no second request, the delete is retried',
      () async {
    final client = SwitchableClient();
    final st = MemoryWalletStore();
    final (w, app, _) = await paired(client: client, store: st);
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 15, label: null)]);
    final appSession = app.session!;
    client.dieAtDelete = true;
    expect((await w.poll() as Refused).cause, isA<StateError>());
    final saved = WalletState.decode(st.bytes!);
    expect(saved.inbox.length, 1, reason: 'saved before the DELETE');
    expect(saved.deletes.length, 1);
    expect(hexOf(saved.deletes.single.id), hexOf(saved.inbox.single.id));
    final probe = Mailbox(server.route);
    expect(await probe.get(saved.inbox.single.id), isNotNull, reason: 'not deleted yet');
    w.dispose();

    // restart while DELETE still fails: the request arrives once; the frame stays at the mailbox
    final client2 = SwitchableClient()..deletesFail = true;
    final w2 = connector(st, client: client2);
    await w2.open();
    expect(await w2.poll(), isA<Deferred<void>>());
    expect(w2.requests.single.requestId, id);
    for (var i = 0; i < 3; i++) {
      await w2.poll();
    }
    expect(w2.requests.length, 1, reason: 'the frame is not fetched again');
    expect(w2.pendingDeletes, 1);
    expect(WalletState.decode(st.bytes!).deletes.length, 1);
    expect(await probe.get(saved.inbox.single.id), isNotNull);
    // DELETE works again: the retried delete clears it
    client2.deletesFail = false;
    expect(await w2.poll(), isA<Done<void>>());
    expect(w2.pendingDeletes, 0);
    expect(WalletState.decode(st.bytes!).deletes, isEmpty);
    expect(await probe.get(saved.inbox.single.id), isNull);
    expect(appSession.info().pendingRequests.length, 1);
    await w2.answer(id, const Declined());
    expect((await app.nextEvent() as EventPaymentResult).result.requestId, id);
  });

  test('a version 1 blob, which has no pending deletes, is read', () async {
    final (w, app, st) = await paired();
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 16, label: null)]);
    await nextRequest(w);
    w.dispose();
    final j = jsonDecode(utf8.decode(st.bytes!)) as Map<String, dynamic>;
    expect(j['v'], 6);
    expect(j['deletes'], isEmpty);
    j
      ..['v'] = 1
      ..remove('deletes')
      ..remove('swapRequests');
    final v1 = MemoryWalletStore()..bytes = Uint8List.fromList(utf8.encode(jsonEncode(j)));
    final w2 = connector(v1);
    expect(await w2.open(), isA<Done<void>>());
    // read, but its offer named no Oblivious HTTP route: no session (CONNECT §2)
    expect(w2.phase, WalletPhase.idle);
    expect(w2.requests, isEmpty);
    // a version 2 blob without its deletes is refused
    j['v'] = 2;
    final cut = MemoryWalletStore()..bytes = Uint8List.fromList(utf8.encode(jsonEncode(j)));
    expect(await connector(cut).open(), isA<Refused<void>>());
  });

  test('an answer whose PUT fails is retried from the persisted outbox', () async {
    final client = SwitchableClient();
    final (w, app, st) = await paired(client: client);
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 9, label: null)]);
    final r = await nextRequest(w);
    client.down = true;
    final o = await w.answer(r.requestId, const Declined('no'));
    expect(o, isA<Deferred<void>>());
    expect(w.outboxLength, 1);
    expect(WalletState.decode(st.bytes!).outbox.length, 1);
    expect(await w.poll(), isA<Deferred<void>>());
    expect(await app.nextEvent(tries: 2), isNull);
    client.down = false;
    expect(await w.poll(), isA<Done<void>>());
    expect(w.outboxLength, 0);
    expect((await app.nextEvent() as EventPaymentResult).result.reason, 'no');

    // variant: the process restarts while the answer is still queued
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 10, label: null)]);
    final r2 = await nextRequest(w);
    client.down = true;
    expect(await w.answer(r2.requestId, const BuiltUnsent(reason: 'offline')), isA<Deferred<void>>());
    w.dispose();
    final w2 = connector(st);
    await w2.open();
    expect(w2.outboxLength, 1);
    expect(await w2.poll(), isA<Done<void>>());
    expect((await app.nextEvent() as EventPaymentResult).result.reason, 'offline');
  });

  test('an app rekey is answered and the session keeps working', () async {
    final (w, app, _) = await paired();
    await app.startRekey();
    for (var i = 0; i < 10 && w.epoch == 0; i++) {
      await w.poll();
    }
    expect(w.epoch, 1);
    final ev = await app.nextEvent() as EventRekeyed;
    expect(ev.epoch, 1);
    expect(ev.reply, isNull);
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 3, label: null)]);
    expect((await nextRequest(w)).payments.single.amountZat, 3);
  });

  test('the wallet starts a rekey when one is due', () async {
    final (w, app, _) = await paired();
    await w.poll(); // records the epoch start
    now += 24 * 3600 - 1;
    await w.poll();
    expect(await app.nextEvent(tries: 2), isNull, reason: 'not due yet');
    now += 1;
    await w.poll();
    final offer = await app.nextEvent() as EventRekeyed; // app accepts, replies
    expect(offer.epoch, 1);
    for (var i = 0; i < 10 && w.epoch == 0; i++) {
      await w.poll();
    }
    expect(w.epoch, 1);
  });

  test('phase guards: one pairing at a time, confirm only when confirming',
      () async {
    final (w, _, _) = await paired();
    final app2 = AppDriver(server.route, () => now);
    final o = await w.pairFromOfferText(await app2.offer());
    expect((o as Refused).cause, isA<StateError>());
    expect(w.phase, WalletPhase.paired);
    expect(await w.confirm(), isA<Refused<void>>());
    expect(await w.reject(), isA<Refused<void>>());

    final fresh = connector(MemoryWalletStore());
    await fresh.open();
    expect(await fresh.confirm(), isA<Refused<void>>());
    expect(await fresh.answer(Uint8List(16), const Declined()), isA<Refused<void>>());
    // honest: the idle connector accepts the same kind of offer
    expect(await fresh.pairFromOfferText(await app2.offer()), isA<Done<String>>());
  });

  test('a handshake the app never finishes times out', () async {
    final w = connector(MemoryWalletStore());
    await w.open();
    final app = AppDriver(server.route, () => now);
    await w.pairFromOfferText(await app.offer());
    now += 300;
    expect(await w.poll(), isA<Done<void>>());
    expect(w.phase, WalletPhase.handshaking, reason: 'still within the timeout');
    now += 1;
    final o = await w.poll();
    expect((o as Refused).cause, isA<ConnectErrorExceptionExpired>());
    expect(w.phase, WalletPhase.idle);
    // the app refuses message 1 after its offer expired as well
    expect(app.acceptMsg1, throwsA(isA<ConnectErrorExceptionExpired>()));
  });

  test('a handshake ends at the offer\'s expiry when that comes before the timeout', () async {
    for (final ttl in [1, 60, 299]) {
      final w = connector(MemoryWalletStore());
      await w.open();
      final app = AppDriver(server.route, () => now);
      final made = now;
      await w.pairFromOfferText(await app.offer(ttl: ttl));
      now = made + ttl;
      expect(await w.poll(), isA<Done<void>>());
      expect(w.phase, WalletPhase.handshaking, reason: 'ttl $ttl: the expiry second itself is in time');
      now += 1;
      final o = await w.poll();
      expect((o as Refused).cause, isA<ConnectErrorExceptionExpired>(), reason: 'ttl $ttl');
      expect(w.phase, WalletPhase.idle);
      // honest: the idle connector takes the next offer
      expect(await w.pairFromOfferText(await app.offer()), isA<Done<String>>());
      expect(w.phase, WalletPhase.handshaking);
    }
  });

  test('a mailbox failure is cleared by the next poll that reaches it; other errors stay', () async {
    final client = SwitchableClient();
    final (w, app, _) = await paired(client: client);
    client.down = true;
    expect(await w.poll(), isA<Deferred<void>>());
    expect(w.lastError, isA<MailboxException>());
    client.down = false;
    expect(await w.poll(), isA<Done<void>>());
    expect(w.lastError, isNull);
    // a refusal is not a mailbox failure: a later good poll leaves it
    app.believeWalletNetwork(Network.main);
    await app.request([const PaymentSpec(address: mainOrchardSaplingUa4, amountZat: 5, label: null)]);
    for (var i = 0; i < 10 && w.lastError == null; i++) {
      await w.poll();
    }
    expect(w.lastError, isA<ConnectErrorExceptionWrongNetwork>());
    expect(await w.poll(), isA<Done<void>>());
    expect(w.lastError, isA<ConnectErrorExceptionWrongNetwork>());
  });

  test('a poll that fetches nothing (confirming) does not clear a mailbox failure', () async {
    final client = SwitchableClient();
    final w = connector(MemoryWalletStore(), client: client);
    await w.open();
    final app = AppDriver(server.route, () => now);
    await w.pairFromOfferText(await app.offer());
    expect(await app.acceptMsg1(), isTrue);
    await w.poll();
    expect(w.phase, WalletPhase.confirming);
    client.down = true;
    expect(await w.reject(), isA<Deferred<void>>());
    expect(w.lastError, isA<MailboxException>());
    expect(w.phase, WalletPhase.idle);
    client.down = false;
    await w.poll(); // idle: the revoke left in the outbox is sent, nothing fetched
    expect(w.lastError, isA<MailboxException>());
  });

  test('a mailbox outage during the handshake is deferred, then continues', () async {
    final client = SwitchableClient();
    final w = connector(MemoryWalletStore(), client: client);
    await w.open();
    final app = AppDriver(server.route, () => now);
    final text = await app.offer();
    client.down = true;
    expect(await w.pairFromOfferText(text), isA<Deferred<String>>());
    expect(w.phase, WalletPhase.handshaking);
    client.down = false;
    await w.poll();
    expect(await app.acceptMsg1(), isTrue);
    await w.poll();
    expect(w.phase, WalletPhase.confirming);
    expect(w.confirmationCode, app.code);
  });

  group('a failed DELETE of a handshake frame costs nothing', () {
    WalletHello hello() => const WalletHello(
        walletName: 'Kit Wallet', network: Network.test, multiRecipient: true, nu63: true,
        queries: false, maxPayments: 0, swaps: false, handoffReturn: true);
    Future<(WalletConnector, ThrowingClient, MemoryWalletStore)> opened() async {
      final (c, st) = (ThrowingClient(), MemoryWalletStore());
      final w = WalletConnector(
          wallet: hello(), store: st, httpClient: c, clock: () => now, pollEvery: const Duration(hours: 1));
      await w.open();
      return (w, c, st);
    }

    for (final (name, error) in [
      ('a String', 'http transport: connection reset' as Object),
      ('an exception', const FormatException('tls')),
      ('an Error', StateError('client defect')),
    ]) {
      test('message 2, $name: confirming at once, the frame deleted later', () async {
        final (w, c, st) = await opened();
        final app = AppDriver(server.route, () => now);
        final text = await app.offer();
        await w.pairFromOfferText(text);
        expect(await app.acceptMsg1(), isTrue);
        final msg2 = WalletPairing.fromOfferText(text, now, hello()).offer().msg2Id;
        c
          ..throwAt = c.posts + 2 // GET message 2, then its DELETE
          ..error = error;
        final o = await w.poll();
        expect(w.phase, WalletPhase.confirming);
        expect(w.confirmationCode, app.code);
        if (error is Error) {
          expect((o as Refused).cause, same(error), reason: 'a defect stays visible');
        } else {
          expect(o, isA<Done<void>>());
        }
        expect(w.pendingDeletes, 1);
        expect(await app.mailbox.get(msg2), isNotNull);
        expect(st.writes, 0, reason: 'nothing is stored before confirm');
        expect(await w.poll(), isA<Done<void>>());
        expect(w.pendingDeletes, 0);
        expect(await app.mailbox.get(msg2), isNull);
        expect(st.writes, 0);
        expect(await w.confirm(), isA<Done<void>>());
        await app.request([const PaymentSpec(address: orchardUa2, amountZat: 5, label: null)]);
        expect((await nextRequest(w)).payments.single.amountZat, 5);
        w.dispose();
      });
    }

    test('message 2, still failing at confirm: saved with the session and retried after a restart', () async {
      final sw = SwitchableClient();
      final st = MemoryWalletStore();
      final w = connector(st, client: sw);
      await w.open();
      final app = AppDriver(server.route, () => now);
      final text = await app.offer();
      await w.pairFromOfferText(text);
      await app.acceptMsg1();
      sw.deletesFail = true;
      await w.poll();
      expect(w.phase, WalletPhase.confirming);
      expect(await w.poll(), isA<Deferred<void>>());
      expect(st.writes, 0);
      expect(await w.confirm(), isA<Done<void>>());
      w.dispose();
      final w2 = connector(st);
      await w2.open();
      expect(w2.pendingDeletes, 1);
      expect(await w2.poll(), isA<Done<void>>());
      expect(w2.pendingDeletes, 0);
      final msg2 = WalletPairing.fromOfferText(text, now, hello()).offer().msg2Id;
      expect(await app.mailbox.get(msg2), isNull);
      w2.dispose();
    });

    test('rejected before it is deleted: nothing of the pairing is stored', () async {
      final sw = SwitchableClient();
      final st = MemoryWalletStore();
      final w = connector(st, client: sw);
      await w.open();
      final app = AppDriver(server.route, () => now);
      await w.pairFromOfferText(await app.offer());
      await app.acceptMsg1();
      sw.deletesFail = true;
      await w.poll();
      expect(w.pendingDeletes, 1);
      expect(await w.reject(), isA<Done<void>>());
      expect((w.pendingDeletes, st.bytes), (0, null));
      expect(await app.nextEvent(), isA<EventRevoked>());
      w.dispose();
    });

    test('message 0 while the app has its turn: no operation until the wallet is in front', () async {
      final (w, c, _) = await opened();
      final app = TestApp(server.route, () => now,
          hello: const AppHello(appName: 'Test App', maxZat: 1000, returnLink: 'https://app.example/ret'));
      c.throwAt = 2; // GET message 0, then its DELETE
      expect(await w.pairFromOfferText(await app.offer(), handedOver: true, canReturn: true), isA<Done<String>>());
      expect((w.wake != null, w.pendingDeletes), (true, 1));
      final sent = c.posts;
      expect(await w.poll(), isA<Done<void>>());
      expect((c.posts, w.pendingDeletes), (sent, 1));
      expect(await app.acceptMsg1(), isTrue);
      expect(await w.onForeground(), isA<Done<void>>());
      expect((w.phase, w.pendingDeletes), (WalletPhase.confirming, 0));
      w.dispose();
      app.close();
    });
  });

  group('a restored request the rules now refuse', () {
    /// A stored session with one waiting request per payee list, its payees
    /// as saved replaced by [saved]: what an earlier release left behind.
    Future<(AppDriver, MemoryWalletStore, List<Uint8List>)> stored(List<List<String>> saved, {bool? marked}) async {
      final (w, app, st) = await paired(queries: true);
      final ids = <Uint8List>[];
      for (var i = 0; i < saved.length; i++) {
        ids.add(await app.request([
          for (var k = 0; k < saved[i].length; k++)
            PaymentSpec(address: k == 0 ? orchardUa2 : orchardUa3, amountZat: 10 + i, label: null)
        ]));
      }
      for (var i = 0; i < 40 && w.requests.length < saved.length; i++) {
        await w.poll();
      }
      w.dispose();
      final j = jsonDecode(utf8.decode(st.bytes!)) as Map<String, dynamic>;
      for (final (i, r) in (j['requests'] as List).indexed) {
        for (final (k, p) in (r['payments'] as List).indexed) {
          p['address'] = saved[i][k];
          if (marked != null) p['transparent'] = marked;
        }
      }
      return (app, MemoryWalletStore()..bytes = utf8.encode(jsonEncode(j)), ids);
    }

    WalletConnector restored(MemoryWalletStore st, {RecordedAnswerHandler? refused, RequestStatusHandler? status}) =>
        WalletConnector(
          wallet: const WalletHello(
              walletName: 'Kit Wallet', network: Network.test, multiRecipient: true, nu63: true,
              queries: true, maxPayments: 0, swaps: false, handoffReturn: false),
          store: st,
          clock: () => now,
          pollEvery: const Duration(hours: 1),
          recordedAnswer: refused,
          requestStatus: status ?? (_) async => const RequestReport(RequestState.unknown),
          txStatus: (ids) async => [for (final _ in ids) TxReport.unread],
        );

    test('a payee saved with the wrong mark is not offered', () async {
      for (final (marked, passes) in [(false, orchardUa2), (true, p2pkhPayee)]) {
        final (_, st, ids) = await stored([
          [p2pkhPayee],
          [orchardUa2],
        ], marked: marked);
        final w = restored(st);
        await w.open();
        expect(w.requests.map((r) => (r.requestIdHex, r.payments.single.address)),
            [(hexOf(ids[passes == p2pkhPayee ? 0 : 1]), passes)]);
        w.dispose();
      }
    });

    test('is not offered and is answered; one that still passes waits for the person', () async {
      final (app, st, ids) = await stored([
        [sapling4],
        [orchardUa2],
        [orchardUa2, sapling4], // one payee of two
        [mainOrchardSaplingUa4], // another network
        [orchardSaplingUa4],
        [orchardUa3],
      ]);
      // opened, saved by another answer and closed without a poll: still
      // held, still not offered
      final idle = restored(st);
      await idle.open();
      expect(idle.requests.map((r) => r.requestIdHex), [hexOf(ids[1]), hexOf(ids[4]), hexOf(ids[5])]);
      expect(await idle.answer(ids[5], const Declined()), isA<Done<void>>());
      final other = (await app.nextEvent() as EventPaymentResult).result;
      expect((hexOf(other.requestId), other.status), (hexOf(ids[5]), ResultStatus.declined));
      idle.dispose();

      final asked = <String>[];
      final w = restored(st, refused: (r, reason) async {
        asked.add(r.requestIdHex);
        expect((reason, r.signing), (refusedPayeeReason, false));
        return (answer: NotBuilt(reason), deposit: null);
      });
      await w.open();
      expect(w.requests.map((r) => r.requestIdHex), [hexOf(ids[1]), hexOf(ids[4])]);
      expect(await w.poll(), isA<Done<void>>());
      expect(asked, [hexOf(ids[0]), hexOf(ids[2]), hexOf(ids[3])]);
      for (final i in [0, 2, 3]) {
        final r = (await app.nextEvent() as EventPaymentResult).result;
        expect((hexOf(r.requestId), r.status, r.reason), (hexOf(ids[i]), ResultStatus.notBuilt, refusedPayeeReason));
      }
      expect(await app.nextEvent(tries: 2), isNull);
      expect(await w.answer(ids[1], const Declined()), isA<Done<void>>());
      expect((await app.nextEvent() as EventPaymentResult).result.status, ResultStatus.declined);
      w.dispose();
      final after = restored(st, refused: (_, _) async => fail('answered once'));
      await after.open();
      await after.poll();
      expect(after.requests.single.requestIdHex, hexOf(ids[4]));
      after.dispose();
    });

    test('is in doubt unless the wallet says it signed nothing', () async {
      final txid = bytes(32, 7);
      for (final (refused, status, want) in <(RecordedAnswerHandler?, RequestReport?, ResultStatus)>[
        ((_, _) async => throw StateError('no record read'), null, ResultStatus.builtUnsent),
        ((_, _) async => (answer: Broadcast(Uint8List(32)), deposit: null), null, ResultStatus.builtUnsent), // refused by the core
        ((_, _) async => (answer: Broadcast(txid), deposit: null), null, ResultStatus.broadcast),
        (null, const RequestReport(RequestState.unknown), ResultStatus.builtUnsent),
        (null, null, ResultStatus.builtUnsent), // the status handler throws
        (null, const RequestReport(RequestState.notBuilt), ResultStatus.notBuilt),
        (null, const RequestReport(RequestState.declined), ResultStatus.declined),
        (null, RequestReport(RequestState.mined, txid: txid, height: 9), ResultStatus.broadcast),
        (null, RequestReport(RequestState.expired, txid: txid), ResultStatus.builtUnsent),
      ]) {
        final (app, st, _) = await stored([
          [sapling4]
        ]);
        final w = restored(st, refused: refused, status: (_) async => status ?? (throw StateError('unreadable')));
        await w.open();
        await w.poll();
        expect((await app.nextEvent() as EventPaymentResult).result.status, want);
        w.dispose();
      }
    });
  });

  test('a stored blob this version cannot read is refused and never overwritten',
      () async {
    final (_, _, good) = await paired();
    final st0 = WalletState.decode(good.bytes!);
    for (final bad in [
      Uint8List.fromList([1, 2, 3]),
      Uint8List.fromList('{"v":3}'.codeUnits),
      // readable blob, session bytes the core refuses
      (WalletState(relay: server.route.relay, routes: [server.route], session: Uint8List.fromList([9, 9]))).encode(),
      (WalletState(relay: server.route.relay, routes: [server.route], session: st0.session!.sublist(1))).encode(),
    ]) {
      final st = MemoryWalletStore()..bytes = bad;
      final w = connector(st);
      expect(await w.open(), isA<Refused<void>>());
      expect(w.phase, WalletPhase.idle);
      // every action stays refused, so nothing writes over the blob
      final app = AppDriver(server.route, () => now);
      expect(await w.pairFromOfferText(await app.offer()), isA<Refused<String>>());
      expect(await w.poll(), isA<Refused<void>>());
      expect(await w.confirm(), isA<Refused<void>>());
      expect(await w.reject(), isA<Refused<void>>());
      expect(await w.answer(Uint8List(16), const Declined()), isA<Refused<void>>());
      expect(await w.revoke(), isA<Refused<void>>());
      expect(st.bytes, bad);
      expect(st.writes, 0);
    }
    // honest: a blob this version wrote is read
    final w = connector(good);
    expect(await w.open(), isA<Done<void>>());
    expect(w.phase, WalletPhase.paired);
    expect(await w.open(), isA<Refused<void>>(), reason: 'open once');
  });

  test('nothing runs before open()', () async {
    final (_, _, st) = await paired();
    final before = st.bytes;
    final w = connector(st);
    final app = AppDriver(server.route, () => now);
    final o = await w.pairFromOfferText(await app.offer());
    expect((o as Refused).cause, isA<StateError>());
    expect(await w.poll(), isA<Refused<void>>());
    expect(await w.revoke(), isA<Refused<void>>());
    expect(st.bytes, before);
    // honest: after open the stored session is there
    await w.open();
    expect(w.phase, WalletPhase.paired);
  });

  // ---------------------------------------------------------- queries (§6.4, §6.5)

  test('a request status is answered from the wallet record after the result', () async {
    final asked = <String>[];
    final mined = bytes(32, 0xab);
    final (w, app, _) = await paired(requestStatus: (rid) async {
      asked.add(hexOf(rid));
      return RequestReport(RequestState.mined, txid: mined, height: 2000000);
    });
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    final r = await nextRequest(w);
    await w.answer(r.requestId, Broadcast(mined));
    expect(await app.nextEvent(), isA<EventPaymentResult>());
    final q = await app.queryRequest(id);
    final ev = await answerOf(w, app) as EventRequestStatus;
    expect(ev.answer.queryId, q);
    expect(ev.answer.requestId, id);
    expect(ev.answer.state, RequestState.mined);
    expect(ev.answer.txid, mined);
    expect(ev.answer.height, 2000000);
    expect(asked, [hexOf(id)]);
    expect(w.outboxLength, 0);
  });

  test('without lifecycle an undecided request gets no status answer; one lost in the mailbox is unknown', () async {
    final (w, app, _) = await paired(); // the default handler answers unknown
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    await nextRequest(w);
    await app.queryRequest(id);
    await w.poll();
    expect(await app.nextEvent(tries: 2), isNull);
    // once answered, a record that says unknown is in doubt (§6.4)
    await w.answer(id, const Declined());
    expect((await app.nextEvent() as EventPaymentResult).result.status, ResultStatus.declined);
    await app.queryRequest(id);
    final ev = await answerOf(w, app) as EventRequestStatus;
    expect(ev.answer.state, RequestState.builtUnsent);
    expect(ev.answer.txid, Uint8List(32));
    expect(w.lastError, isA<ConnectErrorExceptionState>());
    // honest: a request the app sent whose frame never reached the wallet
    final never = app.requestLost([const PaymentSpec(address: orchardUa2, amountZat: 8, label: null)]);
    await app.queryRequest(never);
    now += WalletConnector.shortPollEvery; // the poll that reads past the lost frame
    final ev2 = await answerOf(w, app) as EventRequestStatus;
    expect(ev2.answer.state, RequestState.unknown);
    expect(ev2.answer.requestId, never);
    // an id this app session never sent is refused before anything is sealed (§6.4)
    expect(() => app.session!.queryRequestStatus(RequestId(requestId: bytes(16, 0x5a))),
        throwsA(isA<ConnectErrorExceptionUnknownRequest>()));
  });

  test('handlers that throw answer in doubt: built, not sent and unread', () async {
    final (w, app, _) = await paired(
      requestStatus: (_) async => throw StateError('database locked'),
      txStatus: (_) async => throw StateError('not scanned'),
    );
    await app.queryRequest(app.requestLost([const PaymentSpec(address: orchardUa2, amountZat: 1, label: null)]));
    final r = await answerOf(w, app) as EventRequestStatus;
    expect(r.answer.state, RequestState.builtUnsent);
    expect(r.answer.txid, Uint8List(32));
    final txids = [bytes(32, 1), bytes(32, 2)];
    await app.queryTxs(txids);
    final t = await answerOf(w, app) as EventTxStatus;
    expect(t.answer.entries.map((e) => e.state), [TxState.unread, TxState.unread]);
    expect(t.answer.entries.map((e) => e.txid), txids);
  });

  test('tx status: states and received zatoshi in query order; a bad report is unread', () async {
    var reply = <TxReport>[];
    final (w, app, _) = await paired(txStatus: (ids) async => reply);
    final txids = [for (var i = 1; i <= 5; i++) bytes(32, i)];
    reply = const [
      TxReport(TxState.mined, height: 2100000, receivedZat: 150000),
      TxReport(TxState.waiting, receivedZat: 5),
      TxReport(TxState.expired),
      TxReport(TxState.absent),
      TxReport.unread,
    ];
    await app.queryTxs(txids);
    final t = await answerOf(w, app) as EventTxStatus;
    expect(t.answer.entries.map((e) => e.state),
        [TxState.mined, TxState.waiting, TxState.expired, TxState.absent, TxState.unread]);
    expect(t.answer.entries.map((e) => e.receivedZat), [150000, 5, 0, 0, 0]);
    expect(t.answer.entries.first.height, 2100000);
    expect(t.answer.entries.map((e) => e.txid), txids);
    // a short list, and an absent entry claiming zatoshi: every txid unread
    for (final bad in [
      const [TxReport(TxState.mined, height: 1)],
      const [TxReport(TxState.absent, receivedZat: 5), TxReport.unread, TxReport.unread, TxReport.unread, TxReport.unread],
    ]) {
      reply = bad;
      await app.queryTxs(txids);
      final u = await answerOf(w, app) as EventTxStatus;
      expect(u.answer.entries.map((e) => e.state), List.filled(5, TxState.unread));
    }
  });

  test('a wallet that does not declare queries gets none; one that does must answer them',
      () async {
    final (_, app, _) = await paired(queries: false);
    expect(app.wallet!.queries, isFalse);
    expect(() => app.session!.queryRequestStatus(RequestId(requestId: bytes(16, 1))),
        throwsA(isA<ConnectErrorExceptionQueriesUnsupported>()));
    expect(
        () => WalletConnector(
              wallet: const WalletHello(
                  walletName: 'W',
                  network: Network.test,
                  multiRecipient: true,
                  nu63: true,
                  queries: true,
                  maxPayments: 0,
                  swaps: false,
                  handoffReturn: false),
              store: MemoryWalletStore(),
            ),
        throwsArgumentError);
  });

  test('a query answer survives a crash before it is saved', () async {
    final st = CrashingStore();
    var calls = 0;
    final (w, app, _) = await paired(
        store: st,
        requestStatus: (_) async {
          calls++;
          return const RequestReport(RequestState.declined);
        });
    final rid = app.requestLost([const PaymentSpec(address: orchardUa2, amountZat: 9, label: null)]);
    await app.queryRequest(rid);
    st.crashWhen = (s) => s.outbox.isNotEmpty;
    expect((await w.poll() as Refused).cause, isA<StateError>());
    expect(WalletState.decode(st.bytes!).inbox.length, 1, reason: 'the query frame is kept');
    w.dispose();
    final w2 = connector(st, requestStatus: (_) async {
      calls++;
      return const RequestReport(RequestState.declined);
    });
    await w2.open();
    final ev = await answerOf(w2, app) as EventRequestStatus;
    expect(ev.answer.state, RequestState.declined);
    expect(ev.answer.requestId, rid);
    expect(calls, 2);
  });

  test('labels arrive with the request and survive a restart', () async {
    final (w, app, st) = await paired();
    await app.request([
      const PaymentSpec(address: orchardUa2, amountZat: 7, label: 'Zoë ✓'),
      const PaymentSpec(address: orchardSaplingUa4, amountZat: 8, label: null),
    ]);
    final r = await nextRequest(w);
    expect(r.payments.map((p) => p.label), ['Zoë ✓', null]);
    w.dispose();
    final w2 = connector(st);
    await w2.open();
    expect(w2.requests.single.payments.map((p) => p.label), ['Zoë ✓', null]);
    // a label with a control character never leaves the app
    expect(
        () => app.session!.requestPayment(
            [const PaymentSpec(address: orchardUa2, amountZat: 1, label: 'a\u0007')], 0),
        throwsA(isA<ConnectErrorExceptionLabel>()));
  });

  test('max_payments reaches the app, which splits; the wallet refuses a request over it', () async {
    final (w, app, _) = await paired(maxPayments: 2);
    expect(app.wallet!.maxPayments, 2);
    const three = [
      PaymentSpec(address: orchardUa2, amountZat: 1, label: null),
      PaymentSpec(address: orchardSaplingUa4, amountZat: 2, label: null),
      PaymentSpec(address: orchardUa2, amountZat: 3, label: null),
    ];
    // the app's core refuses one request over the limit
    expect(() => app.session!.requestPayment(three, 0),
        throwsA(isA<ConnectErrorExceptionTooManyPayments>().having((e) => e.max, 'max', 2)));
    // split: 2, then 1
    await app.request(three.sublist(0, 2));
    expect((await nextRequest(w)).payments.length, 2);
    await w.answer(w.requests.first.requestId, const Declined('later'));
    await app.request(three.sublist(2));
    expect((await nextRequest(w)).payments.single.amountZat, 3);
    await w.answer(w.requests.first.requestId, const Declined('later'));
    // an app that ignores the limit: the wallet's core refuses, nothing is queued
    app.forgetWalletMaxPayments();
    await app.request(three);
    for (var i = 0; i < 10 && w.lastError == null; i++) {
      await w.poll();
    }
    expect(w.lastError, isA<ConnectErrorExceptionTooManyPayments>());
    expect(w.requests, isEmpty);
  });

  test('both screens show the same request code', () async {
    final (w, app, st) = await paired();
    final id = await app.request([const PaymentSpec(address: orchardUa2, amountZat: 5, label: null)]);
    final r = await nextRequest(w);
    final code = w.requestCode(r.requestId);
    expect(code, matches(RegExp(r'^[0-9A-HJKMNP-TV-Z]{4}$')));
    expect(code, app.requestCode(id));
    // after a restart, from the stored session
    final w2 = connector(st);
    await w2.open();
    expect(w2.requestCode(w2.requests.single.requestId), code);
    expect(() => connector(MemoryWalletStore()).requestCode(id), throwsStateError);
  });

  test('a wallet offer that expires unread is sent again after 14 days and accepted', () async {
    final (w, app, _) = await paired();
    await w.poll(); // records the epoch start
    now += 24 * 3600;
    await w.poll(); // offers
    // the offer frame expires at the mailbox before the app reads it
    for (final id in app.session!.pollIds(4).ids) {
      await app.mailbox.delete(id);
    }
    expect(await app.nextEvent(tries: 2), isNull);
    now += 14 * 24 * 3600 - 1;
    await w.poll();
    expect(await app.nextEvent(tries: 2), isNull, reason: 'not re-sent yet');
    now += 1;
    await w.poll(); // re-sends
    final ev = await app.nextEvent() as EventRekeyed;
    expect(ev.epoch, 1);
    for (var i = 0; i < 10 && w.epoch == 0; i++) {
      await w.poll();
    }
    expect(w.epoch, 1);
  });

  test('a lost accept is sent again when the app re-sends its offer, across a restart', () async {
    final (w, app, st) = await paired();
    await app.startRekey();
    await w.poll(); // accepts: the wallet moves to epoch 1 and sends the accept
    expect(w.epoch, 1);
    // the accept expires at the mailbox before the app reads it
    for (final id in app.session!.pollIds(4).ids) {
      await app.mailbox.delete(id);
    }
    expect(await app.nextEvent(tries: 2), isNull);
    expect(app.session!.info().epoch, 0);
    // the wallet restarts from its store
    w.dispose();
    final w2 = connector(st);
    expect(await w2.open(), isA<Done<void>>());
    expect(w2.epoch, 1);
    now += 14 * 24 * 3600;
    await app.startRekey(); // the same key again
    await w2.poll(); // answers it with a copy of the accept
    final ev = await app.nextEvent() as EventRekeyed;
    expect(ev.epoch, 1);
    expect(ev.reply, isNull);
    // both in epoch 1 or later: a request goes through
    for (var i = 0; i < 6; i++) {
      await w2.poll();
      await app.nextEvent(tries: 2);
    }
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 13, label: null)]);
    expect((await nextRequest(w2)).payments.single.amountZat, 13);
    expect(app.session!.info().epoch, w2.epoch);
  });

  // ----------------------------------------------------------- swaps (SWAP §2)

  const usdc = SwapPaymentSpec(
      zat: 718453,
      asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
      recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2',
      label: 'Ana',
      expires: 0);
  const deposit = SwapDeposit(provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe');

  Future<IncomingSwapRequest> nextSwap(WalletConnector w) async {
    for (var i = 0; i < 40 && w.swapRequests.isEmpty; i++) {
      await w.poll();
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    return w.swapRequests.first;
  }

  test('a swap request arrives whole, survives a restart, and its answer reaches the app', () async {
    final (w, app, st) = await paired(swaps: true);
    expect(app.wallet!.swaps, isTrue);
    final id = await app.requestSwap(usdc);
    final r = await nextSwap(w);
    expect(r.requestId, id);
    expect(r.payment, usdc);
    expect(w.requests, isEmpty);
    expect(w.requestCode(id), app.requestCode(id));

    final w2 = connector(st, swaps: true);
    await w2.open();
    expect(w2.swapRequests.single.payment, usdc);
    final txid = bytes(32, 0xab);
    expect(await w2.answerSwap(id, Broadcast(txid), deposit: deposit), isA<Done<void>>());
    expect(w2.swapRequests, isEmpty);
    final ev = await app.nextEvent() as EventSwapPaymentResult;
    expect(ev.result.requestId, id);
    expect(ev.result.status, ResultStatus.broadcast);
    expect(ev.result.txid, txid);
    expect((ev.result.provider, ev.result.depositAddress), ('near-intents', deposit.depositAddress));
    final again = await w2.answerSwap(id, const Declined());
    expect((again as Refused).cause, isA<ConnectErrorExceptionUnknownRequest>());
  });

  test('swap answers: declined and not built carry no deposit; built unsent carries one', () async {
    final (w, app, _) = await paired(swaps: true);
    for (final (answer, dep, status) in [
      (const Declined('no'), null, ResultStatus.declined),
      (const NotBuilt('no provider carries USDC on base'), null, ResultStatus.notBuilt),
      (const BuiltUnsent(reason: 'timed out'), const SwapDeposit(provider: 'p', depositAddress: 't1x', depositMemo: '42', reference: 'r1'), ResultStatus.builtUnsent),
    ]) {
      await app.requestSwap(usdc);
      final r = await nextSwap(w);
      expect(await w.answerSwap(r.requestId, answer, deposit: dep), isA<Done<void>>());
      final ev = await app.nextEvent() as EventSwapPaymentResult;
      expect(ev.result.status, status);
      expect(ev.result.depositMemo, dep?.depositMemo ?? '');
      expect(ev.result.reference, dep?.reference ?? '');
    }
  });

  /// A stored session holding one swap request per entry of [saved], each
  /// with those fields replaced after it was saved.
  Future<(AppDriver, MemoryWalletStore, List<Uint8List>)> storedSwaps(List<Map<String, Object>> saved) async {
    final (w, app, st) = await paired(swaps: true);
    final ids = [for (final _ in saved) await app.requestSwap(usdc)];
    for (var i = 0; i < 40 && w.swapRequests.length < saved.length; i++) {
      await w.poll();
    }
    w.dispose();
    final j = jsonDecode(utf8.decode(st.bytes!)) as Map<String, dynamic>;
    for (final (i, r) in (j['swapRequests'] as List).indexed) {
      (r as Map<String, dynamic>).addAll(saved[i]);
    }
    return (app, MemoryWalletStore()..bytes = utf8.encode(jsonEncode(j)), ids);
  }

  test('a restored swap request the rules now refuse is marked, and answered when nothing was built', () async {
    final (app, st, ids) = await storedSwaps([
      {'zat': 0},
      {},
      {'zat': 2100000000000001}, // past the app's limit and the supply
      {'zat': 2100000000000000}, // the limit itself
      {'asset': 'USDC'},
      {'asset': 'eip155:8453/erc20:0x${'a' * 200}'},
      {'recipient': 'has space'},
      {'recipient': ''},
      {'label': 'two\nlines'},
      {'label': ''},
    ]);
    const good = [1, 3, 9];
    final w = connector(st,
        swaps: true, requestStatus: (_) async => const RequestReport(RequestState.notBuilt));
    await w.open();
    expect([for (final (i, r) in w.swapRequests.indexed) if (!r.refused) i], good);
    expect(await w.poll(), isA<Done<void>>());
    expect(w.swapRequests.map((r) => r.requestIdHex), [for (final i in good) hexOf(ids[i])]);
    for (var i = 0; i < ids.length; i++) {
      if (good.contains(i)) continue;
      final r = (await app.nextEvent() as EventSwapPaymentResult).result;
      expect((hexOf(r.requestId), r.status, r.reason), (hexOf(ids[i]), ResultStatus.notBuilt, refusedSwapReason));
    }
    // One that still passes is the person's to decide.
    expect(await w.answerSwap(ids[1], Broadcast(bytes(32, 5)), deposit: deposit), isA<Done<void>>());
    expect((await app.nextEvent() as EventSwapPaymentResult).result.status, ResultStatus.broadcast);
    w.dispose();
  });

  test('a refused swap request that may have been built waits for the answer with its deposit', () async {
    for (final state in [RequestState.unknown, RequestState.builtUnsent, RequestState.broadcast, null]) {
      final (app, st, ids) = await storedSwaps([
        {'recipient': 'has space'}
      ]);
      var asked = 0;
      final w = connector(st, swaps: true, requestStatus: (_) async {
        asked++;
        return state == null ? throw StateError('unreadable') : RequestReport(state);
      });
      await w.open();
      await w.poll();
      await w.poll();
      // a record that says no deposit is read once; one not readable, at each poll
      expect((w.swapRequests.single.refused, asked, w.outboxLength), (true, state == null ? 2 : 1, 0), reason: '$state');
      expect(await app.nextEvent(tries: 2), isNull);
      expect(await w.answerSwap(ids[0], Broadcast(bytes(32, 5)), deposit: deposit), isA<Done<void>>());
      final r = (await app.nextEvent() as EventSwapPaymentResult).result;
      expect((r.status, r.depositAddress), (ResultStatus.broadcast, deposit.depositAddress));
      w.dispose();
    }
  });

  test('a swap answer with the wrong deposit, or as a payment answer, is refused and stays answerable', () async {
    final (w, app, _) = await paired(swaps: true);
    await app.requestSwap(usdc);
    final r = await nextSwap(w);
    final missing = await w.answerSwap(r.requestId, Broadcast(bytes(32, 1)));
    expect((missing as Refused).cause, isA<ArgumentError>());
    final extra = await w.answerSwap(r.requestId, const Declined(), deposit: deposit);
    expect((extra as Refused).cause, isA<ArgumentError>());
    final nameless = await w.answerSwap(r.requestId, Broadcast(bytes(32, 1)),
        deposit: const SwapDeposit(provider: '', depositAddress: 't1x'));
    expect((nameless as Refused).cause, isA<ConnectErrorExceptionSwap>());
    // the plain answer path does not know swap ids
    final plain = await w.answer(r.requestId, const Declined());
    expect((plain as Refused).cause, isA<ConnectErrorExceptionUnknownRequest>());
    expect(w.swapRequests.single.requestIdHex, r.requestIdHex);
    expect(w.outboxLength, 0);
    expect(await w.answerSwap(r.requestId, const Declined('ok')), isA<Done<void>>());
    expect((await app.nextEvent() as EventSwapPaymentResult).result.reason, 'ok');
  });

  test('an app does not send a swap request to a wallet without swaps', () async {
    final (w, app, _) = await paired();
    expect(app.wallet!.swaps, isFalse);
    await expectLater(app.requestSwap(usdc), throwsA(isA<ConnectErrorExceptionSwapsUnsupported>()));
    await w.poll();
    expect(w.swapRequests, isEmpty);
  });

  test('a blob without routes restores no session and drops frames it cannot send', () async {
    final st = MemoryWalletStore();
    final (w, _, _) = await paired(store: st);
    w.dispose();
    final j = jsonDecode(utf8.decode((await st.read())!)) as Map<String, dynamic>;
    expect((j['routes'] as List).single['relay'], server.route.relay);
    expect(j['session'], isNotNull);
    // a version 3 blob, written before offers named an Oblivious HTTP route
    j['v'] = 3;
    j.remove('routes');
    j['outbox'] = [StoredFrame(server.route.relay, Uint8List(16), Uint8List(4096)).toJson()];
    await st.write(utf8.encode(jsonEncode(j)));
    final w2 = connector(st);
    expect(await w2.open(), isA<Done<void>>());
    expect(w2.phase, WalletPhase.idle);
    expect(w2.outboxLength, 0);
    w2.dispose();
    // honest: the same blob with its routes restores the session
    final (w3, _, _) = await paired(store: MemoryWalletStore());
    expect(w3.phase, WalletPhase.paired);
    w3.dispose();
  });

  test('a version 2 blob, which has no swap requests, is read', () async {
    final st = MemoryWalletStore();
    final (w, _, _) = await paired(store: st);
    final blob = (await st.read())!;
    final j = jsonDecode(utf8.decode(blob)) as Map<String, dynamic>;
    expect(j['v'], 6);
    j['v'] = 2;
    j.remove('swapRequests');
    await st.write(utf8.encode(jsonEncode(j)));
    w.dispose();
    final w2 = connector(st);
    expect(await w2.open(), isA<Done<void>>());
    expect(w2.swapRequests, isEmpty);
    // read, but its offer named no Oblivious HTTP route: no session (CONNECT §2)
    expect(w2.phase, WalletPhase.idle);
    // a version 3 blob without its swap requests is refused
    j['v'] = 3;
    final cut = MemoryWalletStore()..bytes = Uint8List.fromList(utf8.encode(jsonEncode(j)));
    expect(await connector(cut).open(), isA<Refused<void>>());
    // a version 4 blob without its routes is refused
    final noRoutes = jsonDecode(utf8.decode(blob)) as Map<String, dynamic>..remove('routes');
    final cut4 = MemoryWalletStore()..bytes = Uint8List.fromList(utf8.encode(jsonEncode(noRoutes)));
    expect(await connector(cut4).open(), isA<Refused<void>>());
    // and one whose key hash is not 32 bytes
    final shortHash = jsonDecode(utf8.decode(blob)) as Map<String, dynamic>;
    ((shortHash['routes'] as List).single as Map<String, dynamic>)['keysHash'] = base64Encode(Uint8List(31));
    final cut5 = MemoryWalletStore()..bytes = Uint8List.fromList(utf8.encode(jsonEncode(shortHash)));
    expect(await connector(cut5).open(), isA<Refused<void>>());
  });

  test('a request sent before the wallet confirms waits until confirm, and a restart mid-confirm restores nothing', () async {
    final st = MemoryWalletStore();
    final w = connector(st);
    await w.open();
    final app = AppDriver(server.route, () => now);
    await w.pairFromOfferText(await app.offer());
    expect(await app.acceptMsg1(), isTrue);
    await w.poll();
    expect(w.phase, WalletPhase.confirming);
    // the app sends a request before the wallet confirms
    await app.request([const PaymentSpec(address: orchardUa2, amountZat: 7, label: null)]);
    for (var i = 0; i < 3; i++) {
      await w.poll();
    }
    expect(w.requests, isEmpty, reason: 'request shown before confirm');
    expect(st.bytes, isNull, reason: 'state persisted before confirm');
    // restart mid-confirm: nothing restored, idle
    final again = connector(st);
    await again.open();
    expect(again.phase, WalletPhase.idle);
    expect(again.requests, isEmpty);
    // confirmed on the original: the request arrives once
    expect(await w.confirm(), isA<Done<void>>());
    final r = await nextRequest(w);
    expect(r.payments.single.amountZat, 7);
    expect(w.requests.length, 1);
  });

  group('same-device pairing without a code (§2.2)', () {
    const returnLink = 'https://my-app.example/zeconnect/return';
    const appHello = AppHello(appName: 'Test App', maxZat: 2100000000000000, returnLink: returnLink);

    /// Reads [app]'s offer into [w] and completes the handshake.
    Future<void> handshake(WalletConnector w, TestApp app,
        {bool handedOver = true, bool canReturn = true, int ttl = 300}) async {
      final text = await app.offer(ttl: ttl);
      expect(await w.pairFromOfferText(text, handedOver: handedOver, canReturn: canReturn), isA<Done<String>>());
      // §2.2 turns: message 1 stored, the wallet wakes the app and waits for the turn back
      final turns = handedOver && canReturn && w.wallet.handoffReturn && app.hello.returnLink != null;
      if (turns) {
        expect(w.takeWake()?.link, '${app.hello.returnLink}#zeconnect1w');
        expect(w.takeWake(), isNull, reason: 'taken once');
      } else {
        expect(w.wake, isNull);
      }
      expect(await app.acceptMsg1(), isTrue);
      if (turns) {
        // parked: a poll reads nothing until the wallet is in front again
        expect(await w.poll(), isA<Done<void>>());
        expect(w.phase, WalletPhase.handshaking);
        expect(await w.onForeground(), isA<Done<void>>());
      } else {
        expect(await w.poll(), isA<Done<void>>());
      }
      expect(w.phase, WalletPhase.confirming);
    }

    Future<WalletConnector> opened({bool handoffReturn = true, WalletStore? store}) async {
      final w = connector(store ?? MemoryWalletStore(), handoffReturn: handoffReturn);
      expect(await w.open(), isA<Done<void>>());
      return w;
    }

    test('approval returns the link and text the app confirms, and the session works', () async {
      final w = await opened();
      final app = TestApp(server.route, () => now, hello: appHello);
      await handshake(w, app);
      expect(w.handoff, isTrue);
      expect(app.handoff, isTrue);
      expect(w.app!.returnLink, returnLink);
      final o = await w.confirm();
      final ret = (o as Done<HandoffReturn?>).value!;
      expect(w.phase, WalletPhase.paired);
      expect(w.handoff, isFalse);
      expect(ret.link, '$returnLink#${ret.retText}');
      expect(ret.retText, startsWith('zeconnect1r:'));
      expect(ret.retText.length, 55);
      expect(app.confirmReturnLink(ret.link), isTrue);
      expect(app.confirmReturnText(ret.retText), isTrue);
      final id = await app.request([PaymentSpec(address: orchardUa2, amountZat: 5, label: null)]);
      final r = await nextRequest(w);
      expect(r.requestId, id);
      app.close();
    });

    test('a return from another pairing is refused by the app', () async {
      final w1 = await opened();
      final a1 = TestApp(server.route, () => now, hello: appHello);
      await handshake(w1, a1);
      final r1 = ((await w1.confirm()) as Done<HandoffReturn?>).value!;
      final w2 = await opened();
      final a2 = TestApp(server.route, () => now, hello: appHello);
      await handshake(w2, a2);
      final r2 = ((await w2.confirm()) as Done<HandoffReturn?>).value!;
      expect(r1.retText, isNot(r2.retText));
      expect(a1.confirmReturnLink(r2.link), isFalse);
      expect(a1.confirmReturnText(r2.retText), isFalse);
      expect(a1.confirmReturnLink(r1.link), isTrue);
      a1.close();
      a2.close();
    });

    test('codes are compared when the wallet cannot return, the offer was scanned, or the wallet does not declare it',
        () async {
      for (final (handedOver, canReturn, declares) in [(true, false, true), (false, false, true), (true, true, false)]) {
        final w = await opened(handoffReturn: declares);
        final app = TestApp(server.route, () => now, hello: appHello);
        await handshake(w, app, handedOver: handedOver, canReturn: canReturn);
        expect(w.handoff, isFalse, reason: '$handedOver $canReturn $declares');
        expect(app.handoff, isFalse, reason: 'the app shows its code');
        expect(w.confirmationCode, app.code);
        expect(((await w.confirm()) as Done<HandoffReturn?>).value, isNull);
        expect(w.phase, WalletPhase.paired);
        app.close();
      }
    });

    test('turns: the wallet wakes the app only after message 1 is stored, and reads message 2 only in front', () async {
      final w = await opened();
      final app = TestApp(server.route, () => now, hello: appHello);
      expect(await w.pairFromOfferText(await app.offer(), handedOver: true, canReturn: true), isA<Done<String>>());
      final wake = w.wake!;
      expect((wake.link, wake.text), ('$returnLink#zeconnect1w', 'zeconnect1w'));
      // message 1 is at the mailbox before the wake is handed out
      expect(await app.acceptMsg1(), isTrue);
      // parked: polls and the clock passing do not read message 2
      for (var i = 0; i < 3; i++) {
        expect(await w.poll(), isA<Done<void>>());
      }
      expect(w.phase, WalletPhase.handshaking);
      expect(w.takeWake(), same(wake));
      expect(w.phase, WalletPhase.handshaking);
      // in front again: message 2 is read and approval asked
      expect(await w.onForeground(), isA<Done<void>>());
      expect((w.phase, w.handoff), (WalletPhase.confirming, true));
      expect(((await w.confirm()) as Done<HandoffReturn?>).value, isNotNull);
      app.close();
    });

    test('no wake without a return: a wallet that cannot return, or an offer with no link, pairs by code', () async {
      for (final (canReturn, hello) in [(false, appHello), (true, const AppHello(appName: 'Test App', maxZat: 1, returnLink: null))]) {
        final w = await opened();
        final app = TestApp(server.route, () => now, hello: hello);
        expect(await w.pairFromOfferText(await app.offer(), handedOver: true, canReturn: canReturn), isA<Done<String>>());
        expect(w.wake, isNull, reason: 'canReturn $canReturn');
        expect(await app.acceptMsg1(), isTrue);
        expect(await w.poll(), isA<Done<void>>());
        expect((w.phase, w.handoff), (WalletPhase.confirming, false), reason: 'canReturn $canReturn');
        expect(w.confirmationCode, app.code);
        app.close();
      }
    });

    test('a parked pairing ends on reject and on expiry, and drops its wake', () async {
      for (final byReject in [true, false]) {
        final w = await opened();
        final app = TestApp(server.route, () => now, hello: appHello);
        final made = now;
        expect(await w.pairFromOfferText(await app.offer(ttl: 60), handedOver: true, canReturn: true), isA<Done<String>>());
        expect(w.wake, isNotNull);
        if (byReject) {
          expect(await w.reject(), isA<Done<void>>());
        } else {
          now = made + 61;
          expect((await w.onForeground() as Refused).cause, isA<ConnectErrorExceptionExpired>());
        }
        expect((w.phase, w.wake), (WalletPhase.idle, null), reason: 'reject $byReject');
        app.close();
      }
    });

    test('takesOffer: idle, or a handshake past its deadline; not while one runs, awaits approval or is paired',
        () async {
      final w = await opened();
      expect(w.takesOffer, isTrue);
      final one = TestApp(server.route, () => now, hello: appHello);
      final made = now;
      expect(await w.pairFromOfferText(await one.offer(ttl: 60), handedOver: true, canReturn: true), isA<Done<String>>());
      expect(w.phase, WalletPhase.handshaking);
      expect(w.takesOffer, isFalse);
      now = made + 60;
      expect(w.takesOffer, isFalse, reason: 'the last second of the offer');
      now = made + 61;
      expect(w.takesOffer, isTrue);
      final two = TestApp(server.route, () => now, hello: appHello);
      expect(await w.pairFromOfferText(await two.offer(), handedOver: true, canReturn: true), isA<Done<String>>());
      expect((w.phase, w.offerAppName), (WalletPhase.handshaking, 'Test App'));
      expect(w.takesOffer, isFalse);
      expect(await w.endHandedOverPairing(), isA<Done<void>>());
      expect((w.phase, w.takesOffer), (WalletPhase.idle, true));
      expect(await w.endHandedOverPairing(), isA<Done<void>>(), reason: 'nothing under way changes nothing');
      // A pairing by a scanned code is no handed-over one: it stays.
      final three = TestApp(server.route, () => now, hello: appHello);
      expect(await w.pairFromOfferText(await three.offer()), isA<Done<String>>());
      expect(await w.endHandedOverPairing(), isA<Done<void>>());
      expect((w.phase, w.takesOffer), (WalletPhase.handshaking, false));
      one.close();
      two.close();
      three.close();
      final (p, app, _) = await paired();
      expect(p.takesOffer, isFalse);
      p.dispose();
      app.close();
    });

    test('canReturn without an offer handed over is refused', () async {
      final w = await opened();
      final app = TestApp(server.route, () => now, hello: appHello);
      final o = await w.pairFromOfferText(await app.offer(), canReturn: true);
      expect((o as Refused).cause, isA<ArgumentError>());
      expect(w.phase, WalletPhase.idle);
      app.close();
    });

    test('a second offer handed over drops both, during the handshake and at approval', () async {
      for (final atApproval in [false, true]) {
        final w = await opened();
        final first = TestApp(server.route, () => now, hello: appHello);
        if (atApproval) {
          await handshake(w, first);
        } else {
          expect(await w.pairFromOfferText(await first.offer(), handedOver: true, canReturn: true), isA<Done<String>>());
          expect(w.phase, WalletPhase.handshaking);
        }
        final second = TestApp(server.route, () => now, hello: appHello);
        final o = await w.pairFromOfferText(await second.offer(), handedOver: true, canReturn: true);
        expect((o as Refused).cause, isA<ConcurrentOffers>());
        expect(w.phase, WalletPhase.idle);
        expect(w.handoff, isFalse);
        expect(w.app, isNull);
        expect(await w.confirm(), isA<Refused<HandoffReturn?>>(), reason: 'nothing left to approve');
        if (atApproval) {
          expect(await first.nextEvent(), isA<EventRevoked>(), reason: 'the first app forgets its session');
        }
        // A third offer, alone, pairs.
        final third = TestApp(server.route, () => now, hello: appHello);
        await handshake(w, third);
        expect(((await w.confirm()) as Done<HandoffReturn?>).value, isNotNull);
        for (final a in [first, second, third]) {
          a.close();
        }
      }
    });

    test('a handed-over offer whose app gave up stops holding the wallet at its expiry', () async {
      for (final viaPoll in [false, true]) {
        final w = await opened();
        final gone = TestApp(server.route, () => now, hello: appHello);
        final made = now;
        // The app never reads message 1: it was in the background, or dropped the pairing.
        expect(await w.pairFromOfferText(await gone.offer(ttl: 60), handedOver: true, canReturn: true),
            isA<Done<String>>());
        expect(await w.poll(), isA<Done<void>>());
        expect(w.phase, WalletPhase.handshaking);
        now = made + 61;
        if (viaPoll) {
          expect((await w.poll() as Refused).cause, isA<ConnectErrorExceptionExpired>());
          expect(w.phase, WalletPhase.idle);
        }
        // The next offer pairs, with or without a poll in between.
        final next = TestApp(server.route, () => now, hello: appHello);
        await handshake(w, next);
        expect(((await w.confirm()) as Done<HandoffReturn?>).value, isNotNull, reason: 'poll: $viaPoll');
        gone.close();
        next.close();
      }
    });

    test('before its expiry a handed-over offer still refuses a second one', () async {
      final w = await opened();
      final first = TestApp(server.route, () => now, hello: appHello);
      final made = now;
      expect(await w.pairFromOfferText(await first.offer(ttl: 60), handedOver: true, canReturn: true),
          isA<Done<String>>());
      now = made + 60;
      final second = TestApp(server.route, () => now, hello: appHello);
      final o = await w.pairFromOfferText(await second.offer(), handedOver: true, canReturn: true);
      expect((o as Refused).cause, isA<ConcurrentOffers>());
      expect(w.phase, WalletPhase.idle);
      first.close();
      second.close();
    });

    test('a scanned offer, or one handed over during a scanned pairing, leaves the first pairing as it was', () async {
      for (final (firstHanded, secondHanded) in [(true, false), (false, true)]) {
        final w = await opened();
        final first = TestApp(server.route, () => now, hello: appHello);
        await handshake(w, first, handedOver: firstHanded, canReturn: firstHanded);
        final second = TestApp(server.route, () => now, hello: appHello);
        final o = await w.pairFromOfferText(await second.offer(), handedOver: secondHanded, canReturn: secondHanded);
        expect((o as Refused).cause, isA<StateError>());
        expect(w.phase, WalletPhase.confirming);
        expect(w.handoff, firstHanded);
        expect(await w.confirm(), isA<Done<HandoffReturn?>>());
        first.close();
        second.close();
      }
    });

    test('a store that fails at approval returns nothing; approving again returns the same', () async {
      final st = CrashingStore();
      final w = await opened(store: st);
      final app = TestApp(server.route, () => now, hello: appHello);
      await handshake(w, app);
      st.crashWhen = (s) => s.session != null;
      expect(await w.confirm(), isA<Refused<HandoffReturn?>>());
      expect(w.phase, WalletPhase.confirming);
      expect(w.handoff, isTrue);
      final ret = ((await w.confirm()) as Done<HandoffReturn?>).value!;
      expect(app.confirmReturnText(ret.retText), isTrue);
      app.close();
    });

    test('approval has 120 s from reading the offer; later it is refused and the app told', () async {
      for (final viaPoll in [false, true]) {
        final w = await opened();
        final app = TestApp(server.route, () => now, hello: appHello);
        final read = now;
        await handshake(w, app);
        expect(w.approveBy, read + 120);
        now += 20;
        expect(w.approveSecondsLeft, 120 - 20);
        now = read + 121;
        expect(w.approveSecondsLeft, 0);
        final o = viaPoll ? await w.poll() : await w.confirm();
        expect((o as Refused).cause, isA<ConnectErrorExceptionExpired>(), reason: 'poll: $viaPoll');
        expect(w.phase, WalletPhase.idle);
        expect(w.handoff, isFalse);
        expect(w.approveBy, isNull);
        expect(await app.nextEvent(), isA<EventRevoked>());
        expect(await w.confirm(), isA<Refused<HandoffReturn?>>(), reason: 'nothing left to approve');
        app.close();
      }
    });

    test('approval never runs past the offer: a shorter offer ends it sooner', () async {
      for (final (ttl, want) in [(30, 30), (119, 119), (120, 120), (121, 120), (300, 120)]) {
        final w = await opened();
        final app = TestApp(server.route, () => now, hello: appHello);
        final made = now;
        await handshake(w, app, ttl: ttl);
        expect(w.approveBy, made + want, reason: 'ttl $ttl');
        if (want < 120) {
          now = made + want + 1;
          final o = await w.confirm();
          expect((o as Refused).cause, isA<ConnectErrorExceptionExpired>(), reason: 'ttl $ttl');
          expect(await app.nextEvent(), isA<EventRevoked>(), reason: 'ttl $ttl');
          now = made;
        }
        app.close();
      }
    });

    test('at the last second approval is taken; code pairings have no such deadline', () async {
      final w = await opened();
      final app = TestApp(server.route, () => now, hello: appHello);
      final read = now;
      await handshake(w, app);
      now = read + 120;
      expect(await w.poll(), isA<Done<void>>());
      expect(((await w.confirm()) as Done<HandoffReturn?>).value, isNotNull);
      app.close();

      final w2 = await opened();
      final app2 = TestApp(server.route, () => now, hello: appHello);
      await handshake(w2, app2, canReturn: false);
      expect(w2.approveBy, isNull);
      expect(w2.approveSecondsLeft, isNull);
      now += 200;
      expect(await w2.poll(), isA<Done<void>>());
      expect(w2.phase, WalletPhase.confirming);
      expect(((await w2.confirm()) as Done<HandoffReturn?>).value, isNull);
      app2.close();
    });

    test('reject at approval sends Revoke and returns nothing', () async {
      final w = await opened();
      final app = TestApp(server.route, () => now, hello: appHello);
      await handshake(w, app);
      expect(await w.reject(), isA<Done<void>>());
      expect(w.phase, WalletPhase.idle);
      expect(w.handoff, isFalse);
      expect(await app.nextEvent(), isA<EventRevoked>());
      app.close();
    });
  });
}
