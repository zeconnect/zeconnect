// WalletConnector's access modules (docs/ACCESS.md) against the real
// zeconnect-mailbox and the real core, the app side played through the same
// binding.
//
//   (cd ../../ffi && cargo build --features dev-relay)
//   (cd ../../mailbox && cargo build --bin zeconnect-mailbox --bin zeconnect-ohttp-relay)
//   flutter test test/access_test.dart
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart';
import 'package:zeconnect_wallet/src/state.dart';
import 'package:zeconnect_wallet/testing.dart' show TestApp, TestMailbox;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'support.dart';

const port = int.fromEnvironment('ZECONNECT_ACCESS_TEST_PORT', defaultValue: 18801);
const all = AccessModule.known;
final seed = Uint8List.fromList(List.filled(32, 7));

void main() {
  late TestMailbox server;
  var now = 1800000000;

  setUpAll(() async {
    loadHostLibrary();
    server = await startMailbox(port);
  });
  tearDownAll(() => server.kill());

  /// What each handler was asked, in order.
  final asked = <String>[];

  WalletConnector connector(
    WalletStore store, {
    int modules = all,
    bool viewOnly = false,
    SessionAddressHandler? sessionAddress,
    HistoryHandler? history,
  }) =>
      WalletConnector(
        wallet: WalletHello(
            walletName: 'Kit Wallet',
            network: Network.test,
            multiRecipient: true,
            nu63: true,
            queries: false,
            maxPayments: 0,
            swaps: false,
            handoffReturn: false,
            access: true,
            viewOnly: viewOnly),
        store: store,
        clock: () => now,
        pollEvery: const Duration(hours: 1),
        accessModules: modules,
        sessionAddress: sessionAddress ??
            () async {
              asked.add('address');
              return orchardUa2;
            },
        history: history ?? (scope) async => const HistoryPage([]),
      );

  Future<(WalletConnector, TestApp, MemoryWalletStore)> paired({
    int modules = all,
    bool viewOnly = false,
    int appMaxZat = 2100000000000000,
    SessionAddressHandler? sessionAddress,
    HistoryHandler? history,
  }) async {
    final st = MemoryWalletStore();
    final w = connector(st,
        modules: modules, viewOnly: viewOnly, sessionAddress: sessionAddress, history: history);
    expect(await w.open(), isA<Done<void>>());
    final app = TestApp(server.route, () => now,
        hello: AppHello(appName: 'Test App', maxZat: appMaxZat, returnLink: null));
    expect(await w.pairFromOfferText(await app.offer()), isA<Done<String>>());
    expect(await app.acceptMsg1(), isTrue);
    expect(await w.poll(), isA<Done<void>>());
    expect(await w.confirm(), isA<Done<void>>());
    expect(w.phase, WalletPhase.paired);
    asked.clear();
    return (w, app, st);
  }

  Future<void> put(TestApp app, Outgoing o) => app.mailbox.put(o.id, o.frame);

  /// Polls the wallet until the app sees the next event.
  Future<Event> answerOf(WalletConnector w, TestApp app) async {
    for (var i = 0; i < 40; i++) {
      await w.poll();
      final ev = await app.nextEvent(tries: 2);
      if (ev != null) return ev;
    }
    throw StateError('no answer');
  }

  /// Polls the wallet until [until] holds.
  Future<void> pollUntil(WalletConnector w, bool Function() until) async {
    for (var i = 0; i < 40 && !until(); i++) {
      await w.poll();
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    expect(until(), isTrue);
  }

  /// Asks for [modules] and has the person choose [chosen]; returns the grant.
  Future<AccessGrant> grant(WalletConnector w, TestApp app, int modules, int chosen, {int since = 0}) async {
    await put(app, app.session!.requestAccess(modules).outgoing);
    await pollUntil(w, () => w.accessRequests.isNotEmpty);
    expect(await w.grantAccess(w.accessRequests.single.requestId, chosen, since: since), isA<Done<void>>());
    return ((await app.nextEvent()) as EventAccessGrant).grant;
  }

  SignInRequest signInRequest({List<int> algs = const [3, 1]}) => SignInRequest(
      queryId: Uint8List(16),
      origin: 'https://explorer.example',
      nonce: Uint8List.fromList(List.filled(32, 2)),
      issuedAt: now,
      expires: now + 600,
      algs: algs);

  test('a request for nothing new is answered at once with what the wallet supports, and shows nothing', () async {
    final (w, app, _) = await paired(modules: AccessModule.address | AccessModule.appHistory);
    await put(app, app.session!.requestAccess(0).outgoing);
    final g = (await answerOf(w, app) as EventAccessGrant).grant;
    expect((g.supported, g.granted), (AccessModule.address | AccessModule.appHistory, 0));
    expect(w.accessRequests, isEmpty);
    // only modules the wallet does not offer, one of them unknown
    await put(app, app.session!.requestAccess(AccessModule.signIn | 1 << 20).outgoing);
    expect((await answerOf(w, app) as EventAccessGrant).grant.granted, 0);
    expect(w.accessRequests, isEmpty);
    // honest: one module it offers is shown
    await put(app, app.session!.requestAccess(AccessModule.appHistory | 1 << 20).outgoing);
    await pollUntil(w, () => w.accessRequests.isNotEmpty);
    w.dispose();
    app.close();
  });

  test('a grant adds only what the person chose, the request asked for and the wallet offers', () async {
    final (w, app, _) = await paired(modules: all & ~AccessModule.appHistory);
    final g = await grant(w, app, AccessModule.address | AccessModule.appHistory | 1 << 20,
        AccessModule.address | AccessModule.appHistory | AccessModule.signIn);
    expect(g.granted, AccessModule.address);
    expect(w.grantedModules, AccessModule.address);
    expect(app.session!.info().granted, AccessModule.address);
    final declined = await grant(w, app, AccessModule.signIn, 0);
    expect(declined.granted, AccessModule.address, reason: 'declining keeps what is held');
    expect(await w.grantAccess(Uint8List(16), AccessModule.address), isA<Refused<void>>());
    w.dispose();
    app.close();
  });

  test('fullHistory needs the person\'s since, and keeps it while held', () async {
    final (w, app, _) = await paired();
    final sent = app.session!.requestAccess(AccessModule.fullHistory);
    await put(app, sent.outgoing);
    await pollUntil(w, () => w.accessRequests.isNotEmpty);
    final o = await w.grantAccess(sent.requestId, AccessModule.fullHistory);
    expect((o as Refused<void>).cause, isA<ArgumentError>());
    expect(w.accessRequests, hasLength(1), reason: 'a refused grant leaves the request to answer');
    expect(await w.grantAccess(sent.requestId, AccessModule.fullHistory, since: now - 86400), isA<Done<void>>());
    expect(((await app.nextEvent()) as EventAccessGrant).grant.since, now - 86400);
    final later = await grant(w, app, AccessModule.address, AccessModule.address, since: 5);
    expect(later.since, now - 86400, reason: 'since does not change while fullHistory is held');
    expect(w.fullHistorySince, now - 86400);
    w.dispose();
    app.close();
  });

  test('the session address is asked once and given to every query, across a restart', () async {
    final (w, app, store) = await paired();
    await grant(w, app, AccessModule.address, AccessModule.address);
    for (var i = 0; i < 2; i++) {
      await put(app, app.session!.queryAddress().outgoing);
      expect((await answerOf(w, app) as EventAddress).answer.address, orchardUa2);
    }
    expect(asked, ['address']);
    w.dispose();
    final restarted = connector(store, sessionAddress: () async => throw StateError('asked again'));
    expect(await restarted.open(), isA<Done<void>>());
    await put(app, app.session!.queryAddress().outgoing);
    expect((await answerOf(restarted, app) as EventAddress).answer.address, orchardUa2);
    restarted.dispose();
    app.close();
  });

  test('a kept session address the core refuses is asked for again', () async {
    for (final kept in [sapling4, mainOrchardSaplingUa4]) {
      final (w, app, store) = await paired();
      await grant(w, app, AccessModule.address, AccessModule.address);
      await put(app, app.session!.queryAddress().outgoing);
      expect((await answerOf(w, app) as EventAddress).answer.address, orchardUa2);
      w.dispose();
      final j = jsonDecode(utf8.decode(store.bytes!)) as Map<String, dynamic>;
      expect(j['sessionAddress'], orchardUa2);
      store.bytes = utf8.encode(jsonEncode({...j, 'sessionAddress': kept}));

      final answers = [null, orchardUa3, orchardUa2];
      asked.clear();
      final again = connector(store, sessionAddress: () async {
        asked.add('address');
        return answers.removeAt(0) ?? (throw StateError('not now'));
      });
      expect(await again.open(), isA<Done<void>>());
      // the wallet cannot give one yet: unanswered, and asked at the next query
      await put(app, app.session!.queryAddress().outgoing);
      await pollUntil(again, () => asked.length == 1);
      for (var i = 0; i < 2; i++) {
        await put(app, app.session!.queryAddress().outgoing);
        expect((await answerOf(again, app) as EventAddress).answer.address, orchardUa3);
      }
      expect(asked, hasLength(2), reason: 'the new one is kept');
      expect(WalletState.decode(store.bytes!).sessionAddress, orchardUa3);
      again.dispose();
      app.close();
    }
  });

  test('modules this wallet no longer offers: a waiting request for them is answered, the rest of the grant works',
      () async {
    final (w, app, store) = await paired();
    await grant(w, app, AccessModule.address | AccessModule.fullHistory, AccessModule.address | AccessModule.fullHistory,
        since: now - 5);
    // waiting when the wallet is replaced: one for signIn alone, one for appHistory too
    await put(app, app.session!.requestAccess(AccessModule.signIn).outgoing);
    await put(app, app.session!.requestAccess(AccessModule.signIn | AccessModule.appHistory).outgoing);
    await put(app, app.session!.requestAccess(AccessModule.appHistory).outgoing);
    await pollUntil(w, () => w.accessRequests.length == 3);
    final [IncomingAccessRequest(requestId: alone), IncomingAccessRequest(requestId: both), IncomingAccessRequest(requestId: third)] = w.accessRequests;
    w.dispose();

    // saved by another answer and closed without a poll: still held
    final idle = connector(store, modules: AccessModule.address | AccessModule.appHistory);
    expect(await idle.open(), isA<Done<void>>());
    expect(await idle.grantAccess(third, 0), isA<Done<void>>());
    final declined = (await app.nextEvent() as EventAccessGrant).grant;
    expect((hexOf(declined.requestId), declined.granted), (hexOf(third), AccessModule.address));
    idle.dispose();

    final fewer = connector(store, modules: AccessModule.address | AccessModule.appHistory);
    expect(await fewer.open(), isA<Done<void>>());
    expect(fewer.accessRequests.map((r) => r.requestIdHex), [hexOf(both)], reason: 'nothing to show for signIn');
    final first = (await answerOf(fewer, app) as EventAccessGrant).grant;
    expect((hexOf(first.requestId), first.granted, first.since), (hexOf(alone), AccessModule.address, 0));
    expect(await fewer.grantAccess(both, AccessModule.appHistory), isA<Done<void>>());
    expect((await answerOf(fewer, app) as EventAccessGrant).grant.granted, AccessModule.address | AccessModule.appHistory);
    expect(await fewer.withdrawAccess(AccessModule.address), isA<Done<void>>());
    expect((await answerOf(fewer, app) as EventAccessGrant).grant.granted, AccessModule.appHistory);
    fewer.dispose();
    app.close();
  });

  group('sign-ins the person has not decided', () {
    Future<(WalletConnector, TestApp, MemoryWalletStore, List<String>)> asked16() async {
      final (w, app, st) = await paired();
      await grant(w, app, AccessModule.signIn | AccessModule.address, AccessModule.signIn | AccessModule.address);
      final ids = <String>[];
      for (var i = 0; i < 16; i++) {
        final q = app.session!.requestSignIn(signInRequest());
        await put(app, q.outgoing);
        ids.add(hexOf(q.queryId));
      }
      await pollUntil(w, () => w.signInRequests.length == 16);
      return (w, app, st, ids);
    }

    List<String> held(WalletConnector w) => [for (final r in w.signInRequests) r.queryIdHex];

    test('16 wait, and the oldest of them can be answered', () async {
      final (w, app, _, ids) = await asked16();
      expect(held(w), ids);
      expect(await w.answerSignIn(w.signInRequests.first.queryId, approved: false), isA<Done<void>>());
      expect((await app.nextEvent() as EventSignIn).outcome, isA<SignInOutcomeDeclined>());
      w.dispose();
      app.close();
    });

    test('one more, of any kind, takes the place of the oldest, also after a restart', () async {
      final (w, app, st, ids) = await asked16();
      final size = st.bytes!.length;
      for (var i = 0; i < 20; i++) {
        final q = app.session!.requestSignIn(signInRequest());
        await put(app, q.outgoing);
        ids.add(hexOf(q.queryId));
      }
      await pollUntil(w, () => w.signInRequests.isNotEmpty && held(w).last == ids.last);
      expect(held(w), ids.sublist(20));
      expect(st.bytes!.length, lessThan(size + 200), reason: 'what is saved does not grow');
      // an address query opens as the seventeenth
      await put(app, app.session!.queryAddress().outgoing);
      expect(await answerOf(w, app), isA<EventAddress>());
      expect(held(w), ids.sublist(21));
      w.dispose();

      // a state saved with more of them than the core holds
      final full = WalletState.decode(st.bytes!);
      full.signIns.insert(0, IncomingSignIn(signInRequest()));
      await st.write(full.encode());
      final again = connector(st);
      expect(await again.open(), isA<Done<void>>());
      expect(held(again), ids.sublist(21));
      for (final r in again.signInRequests) {
        expect(await again.answerSignIn(r.queryId, approved: false), isA<Done<void>>());
      }
      again.dispose();
      app.close();
    });

    test('one past its end is not offered, and is answered declined', () async {
      final (w, app, _) = await paired();
      await grant(w, app, AccessModule.signIn, AccessModule.signIn);
      await put(app, app.session!.requestSignIn(signInRequest()).outgoing);
      await pollUntil(w, () => w.signInRequests.isNotEmpty);
      now += 600;
      expect(w.signInRequests, hasLength(1), reason: 'its last second');
      now += 1;
      expect(w.signInRequests, isEmpty);
      expect((await answerOf(w, app) as EventSignIn).outcome, isA<SignInOutcomeDeclined>());
      // one that arrives past its end is never offered
      var offered = 0;
      w.addListener(() => offered += w.signInRequests.length);
      final late = app.session!.requestSignIn(signInRequest());
      now += 601;
      await put(app, late.outgoing);
      expect((await answerOf(w, app) as EventSignIn).outcome, isA<SignInOutcomeDeclined>());
      expect(offered, 0);
      now -= 1202;
      w.dispose();
      app.close();
    });
  });

  test('a transparent or failing session address leaves the query unanswered and is asked again', () async {
    var answer = 'tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU';
    final (w, app, _) = await paired(sessionAddress: () async {
      asked.add('address');
      if (answer.isEmpty) throw StateError('no address');
      return answer;
    });
    await grant(w, app, AccessModule.address, AccessModule.address);
    for (final bad in ['tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU', '']) {
      answer = bad;
      asked.clear();
      await put(app, app.session!.queryAddress().outgoing);
      await pollUntil(w, () => asked.isNotEmpty);
      await w.poll();
      expect(await app.nextEvent(tries: 4), isNull, reason: 'no answer for ${bad.isEmpty ? 'a failure' : bad}');
    }
    answer = orchardUa3;
    asked.clear();
    await put(app, app.session!.queryAddress().outgoing);
    expect((await answerOf(w, app) as EventAddress).answer.address, orchardUa3);
    expect(asked, ['address']);
    w.dispose();
    app.close();
  });

  test('a sign-in ending later than the core signs is declined and never offered', () async {
    final (w, app, _) = await paired();
    await grant(w, app, AccessModule.signIn, AccessModule.signIn);
    SignInRequest ending(int ahead) => SignInRequest(
        queryId: Uint8List(16),
        origin: 'https://explorer.example',
        nonce: Uint8List.fromList(List.filled(32, 2)),
        issuedAt: now + ahead - 86400,
        expires: now + ahead,
        algs: const [1]);
    var offered = 0;
    w.addListener(() => offered += w.signInRequests.length);
    await put(app, app.session!.requestSignIn(ending(86701)).outgoing);
    expect((await answerOf(w, app) as EventSignIn).outcome, isA<SignInOutcomeDeclined>());
    expect(offered, 0);
    // the last second the core signs: offered, and signed
    final q = app.session!.requestSignIn(ending(86700));
    await put(app, q.outgoing);
    await pollUntil(w, () => w.signInRequests.isNotEmpty);
    expect(await w.answerSignIn(q.queryId, approved: true, seed: seed), isA<Done<void>>());
    Event? ev;
    while ((ev = await app.nextEvent()) is EventSignInPending) {}
    expect((ev as EventSignIn).outcome, isA<SignInOutcomeSigned>());
    w.dispose();
    app.close();
  });

  test('sign-in: approved signs for the origin, declined answers declined, a seed only to sign', () async {
    final (w, app, _) = await paired();
    await grant(w, app, AccessModule.signIn, AccessModule.signIn);
    Future<Uint8List> ask() async {
      final q = app.session!.requestSignIn(signInRequest());
      await put(app, q.outgoing);
      await pollUntil(w, () => w.signInRequests.isNotEmpty);
      return q.queryId;
    }

    final q = await ask();
    expect(w.signInRequests.single.request.origin, 'https://explorer.example');
    expect(((await w.answerSignIn(q, approved: true)) as Refused<void>).cause, isA<ArgumentError>());
    expect(((await w.answerSignIn(q, approved: false, seed: seed)) as Refused<void>).cause, isA<ArgumentError>());
    expect(((await w.answerSignIn(Uint8List(16), approved: false)) as Refused<void>).cause,
        isA<ConnectErrorExceptionUnknownQuery>());
    expect(await w.answerSignIn(q, approved: true, seed: seed), isA<Done<void>>());
    expect(w.signInRequests, isEmpty);
    Event? ev;
    while ((ev = await app.nextEvent()) is EventSignInPending) {}
    final signed = (ev as EventSignIn).outcome as SignInOutcomeSigned;
    expect((signed.alg, signed.publicKey.length, signed.signature.length), (3, 2592, 4627));

    final q2 = await ask();
    expect(await w.answerSignIn(q2, approved: false), isA<Done<void>>());
    expect(((await app.nextEvent()) as EventSignIn).outcome, isA<SignInOutcomeDeclined>());

    final q3 = await ask();
    now += 601;
    final late = await w.answerSignIn(q3, approved: true, seed: seed);
    expect((late as Refused<void>).cause, isA<ConnectErrorExceptionExpired>());
    expect(await w.answerSignIn(q3, approved: false), isA<Done<void>>());
    w.dispose();
    app.close();
  });

  test('history: appHistory from the pairing time, fullHistory from the grant, unread on a failure', () async {
    final pairedAt = now;
    var fail = false;
    var oldestFirst = false;
    final (w, app, _) = await paired(history: (scope) async {
      asked.add('history ${scope.full} ${scope.since} ${scope.cursor}');
      if (fail) throw StateError('history not read');
      final e = [
        for (final (n, t) in [(1, 20), (2, 10)])
          HistoryEntry(
              txid: Uint8List.fromList(List.filled(32, n)),
              state: HistoryState.mined,
              height: 5,
              time: scope.since + t,
              inZat: 1000,
              outZat: 0),
      ];
      return HistoryPage(oldestFirst ? e.reversed.toList() : e, next: 7);
    });
    now += 50;
    await grant(w, app, AccessModule.appHistory, AccessModule.appHistory);
    await put(app, app.session!.queryHistory(0).outgoing);
    final a = (await answerOf(w, app) as EventHistory).answer;
    expect((a.read, a.since, a.next, a.entries.length), (true, pairedAt, 7, 2));
    await grant(w, app, AccessModule.fullHistory, AccessModule.fullHistory, since: 1000);
    await put(app, app.session!.queryHistory(7).outgoing);
    final f = (await answerOf(w, app) as EventHistory).answer;
    expect((f.read, f.since), (true, 1000));
    expect(asked, ['history false $pairedAt 0', 'history true 1000 7']);
    fail = true;
    await put(app, app.session!.queryHistory(0).outgoing);
    final u = (await answerOf(w, app) as EventHistory).answer;
    expect((u.read, u.entries.length, u.since), (false, 0, 1000));
    fail = false;
    oldestFirst = true;
    await put(app, app.session!.queryHistory(0).outgoing);
    expect((await answerOf(w, app) as EventHistory).answer.read, isFalse, reason: 'a page the core refuses is unread');
    w.dispose();
    app.close();
  });

  test('withdrawal narrows the grant, drops waiting sign-ins, and the module is refused after', () async {
    final (w, app, _) = await paired();
    await grant(w, app, AccessModule.signIn | AccessModule.appHistory, AccessModule.signIn | AccessModule.appHistory);
    await put(app, app.session!.requestSignIn(signInRequest(algs: [1])).outgoing);
    await pollUntil(w, () => w.signInRequests.isNotEmpty);
    expect(await w.withdrawAccess(AccessModule.signIn), isA<Done<void>>());
    expect(w.signInRequests, isEmpty);
    expect(w.grantedModules, AccessModule.appHistory);
    final g = ((await app.nextEvent()) as EventAccessGrant).grant;
    expect(g.requestId, Uint8List(16), reason: 'a withdrawal names no request');
    expect(g.granted, AccessModule.appHistory);
    expect(() => app.session!.requestSignIn(signInRequest(algs: [1])), throwsA(isA<ConnectErrorException>()));
    await put(app, app.session!.queryHistory(0).outgoing);
    expect((await answerOf(w, app) as EventHistory).answer.read, isTrue, reason: 'appHistory still answers');
    w.dispose();
    app.close();
  });

  test('waiting requests survive a restart; the core\'s window of 4 is kept, answered-at-once ones included',
      () async {
    final (w, app, store) = await paired(modules: AccessModule.address | AccessModule.appHistory);
    final ids = <Uint8List>[];
    for (var i = 0; i < 5; i++) {
      final sent = app.session!.requestAccess(AccessModule.address);
      ids.add(sent.requestId);
      await put(app, sent.outgoing);
    }
    await pollUntil(w, () => w.accessRequests.length == 4);
    await w.poll();
    expect([for (final r in w.accessRequests) r.requestIdHex], [for (final i in ids.skip(1)) hexOf(i)]);
    w.dispose();
    final restarted = connector(store, modules: AccessModule.address | AccessModule.appHistory);
    expect(await restarted.open(), isA<Done<void>>());
    expect(restarted.accessRequests, hasLength(4));
    // one answered at once still opens in the core and forgets the oldest
    await put(app, app.session!.requestAccess(0).outgoing);
    await answerOf(restarted, app);
    expect([for (final r in restarted.accessRequests) r.requestIdHex], [for (final i in ids.skip(2)) hexOf(i)]);
    expect(await restarted.grantAccess(ids[2], AccessModule.address), isA<Done<void>>());
    expect(((await app.nextEvent()) as EventAccessGrant).grant.granted, AccessModule.address);
    restarted.dispose();
    app.close();
  });

  test('a view-only app pairs only with a wallet that declares viewOnly', () async {
    final (w, app, _) = await paired(viewOnly: true, appMaxZat: 0);
    expect((w.viewOnly, app.session!.info().viewOnly), (true, true));
    expect(() => app.session!.requestPayment([const PaymentSpec(address: orchardUa2, amountZat: 1, label: null)], 0),
        throwsA(isA<ConnectErrorException>()));
    w.dispose();
    app.close();

    final w2 = connector(MemoryWalletStore());
    expect(await w2.open(), isA<Done<void>>());
    final app2 =
        TestApp(server.route, () => now, hello: const AppHello(appName: 'Test App', maxZat: 0, returnLink: null));
    await w2.pairFromOfferText(await app2.offer());
    expect(w2.phase, WalletPhase.handshaking);
    await expectLater(app2.acceptMsg1(), throwsA(isA<ConnectErrorExceptionAccessUnsupported>()));
    w2.dispose();
    app2.close();
  });

  test('a connector refuses modules it cannot answer', () {
    final store = MemoryWalletStore();
    WalletConnector make(
            {bool access = true, int modules = all, bool address = true, bool history = true}) =>
        WalletConnector(
          wallet: WalletHello(
              walletName: 'Kit Wallet',
              network: Network.test,
              multiRecipient: true,
              nu63: true,
              queries: false,
              maxPayments: 0,
              swaps: false,
              handoffReturn: false,
              access: access),
          store: store,
          accessModules: modules,
          sessionAddress: address ? () async => orchardUa2 : null,
          history: history ? (_) async => const HistoryPage([]) : null,
        );
    expect(() => make(access: false), throwsArgumentError);
    expect(() => make(modules: 1 << 5), throwsArgumentError);
    expect(() => make(modules: 1 << 3), throwsArgumentError, reason: 'bit 3 is not assigned');
    expect(() => make(address: false), throwsArgumentError);
    expect(() => make(history: false), throwsArgumentError);
    expect(() => make(modules: AccessModule.fullHistory, history: false), throwsArgumentError);
    make().dispose();
    make(modules: AccessModule.signIn, address: false, history: false).dispose();
    make(access: false, modules: 0, address: false, history: false).dispose();
  });

  test('state version 5 keeps waiting access requests and sign-ins; version 4 reads with none', () {
    final st = WalletState(
      session: Uint8List(3),
      relay: 'https://relay.example',
      accessRequests: [IncomingAccessRequest(Uint8List.fromList(List.filled(16, 9)), 1 << 20 | 1)],
      signIns: [IncomingSignIn(signInRequest())],
      sessionAddress: orchardUa2,
      pairedAt: 1234,
    );
    final back = WalletState.decode(st.encode());
    expect(back.accessRequests.single.modules, 1 << 20 | 1);
    expect(back.signIns.single.toJson(), st.signIns.single.toJson());
    expect(back.signIns.single.request.algs, [3, 1]);
    expect((back.sessionAddress, back.pairedAt), (orchardUa2, 1234));
    final v4 = jsonDecode(utf8.decode(st.encode())) as Map<String, dynamic>
      ..['v'] = 4
      ..remove('accessRequests')
      ..remove('signIns')
      ..remove('sessionAddress')
      ..remove('pairedAt');
    final old = WalletState.decode(utf8.encode(jsonEncode(v4)));
    expect((old.accessRequests.length, old.signIns.length, old.sessionAddress, old.pairedAt), (0, 0, null, null));
    expect(() => WalletState.decode(utf8.encode(jsonEncode(v4..['v'] = 6))), throwsFormatException);
  });
}
