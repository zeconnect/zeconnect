// A wallet that declares `lifecycle` (CONNECT §6.7, §5.4, §6.4): the pairing
// confirmed to the app, one gate before signing, requests that expire, are
// withdrawn or end with the pairing, and status answers about them. The core
// is the real one; the directory is the map of cadence_test.dart.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart';
import 'package:zeconnect_wallet/src/state.dart' show WalletState;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'cadence_test.dart' show App, Directory, Side;
import 'support.dart' show loadHostLibrary, orchardUa2;

class Store extends MemoryWalletStore {
  bool fail = false;
  @override
  Future<void> write(Uint8List b) async => fail ? throw StateError('store locked') : super.write(b);
}

const usdc = SwapPaymentSpec(
    zat: 718453,
    asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
    recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2',
    label: 'Ana',
    expires: 0,
    owed: '7.25');
const deposit = SwapDeposit(
    provider: 'near-intents', depositAddress: 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe', reference: 'ref-1', quoted: '7.1834');
final txid = Uint8List.fromList(List.filled(32, 9));

/// A wallet that drives the connector itself, and the app it is paired with.
class Pair {
  int now = 1800000000;
  late final Directory d = Directory(() => now);
  final store = Store();
  late WalletConnector w = connector();
  late final App app = App(d);

  /// The wallet's record of each request, by id hex.
  final records = <String, RecordedAnswer>{};
  bool recordsReadable = true;

  /// The report for a request in [records]; derived from it when null.
  RequestReport? report;

  WalletConnector connector() => WalletConnector(
        wallet: const WalletHello(
            walletName: 'Kit Wallet',
            network: Network.test,
            multiRecipient: true,
            nu63: true,
            queries: true,
            maxPayments: 0,
            swaps: true,
            handoffReturn: false,
            lifecycle: true),
        store: store,
        mailboxFactory: (_, client) => Side(d, wallet: true, client: client),
        clock: () => now,
        requestStatus: (id) async {
          final r = _record(hexOf(id));
          return report ??
              switch (r?.answer) {
                null => const RequestReport(RequestState.unknown),
                Declined() => const RequestReport(RequestState.declined),
                NotBuilt() => const RequestReport(RequestState.notBuilt),
                BuiltUnsent(:final txid) => RequestReport(RequestState.builtUnsent, txid: txid, deposit: r!.deposit),
                Broadcast(:final txid) => RequestReport(RequestState.broadcast, txid: txid, deposit: r!.deposit),
              };
        },
        txStatus: (ids) async => [for (final _ in ids) TxReport.unread],
        recordedAnswer: (r, reason) async {
          final held = _record(r.requestIdHex);
          if (held == null && r.signing) return (answer: const BuiltUnsent(), deposit: null);
          return records[r.requestIdHex] ??= (answer: NotBuilt(reason), deposit: null);
        },
      );

  RecordedAnswer? _record(String key) => recordsReadable ? records[key] : throw StateError('unreadable');

  /// The process ends and starts again.
  Future<void> restart() async {
    w.dispose();
    w = connector();
    expect(await w.open(), isA<Done<void>>());
  }

  Future<void> handshake() async {
    expect(await w.open(), isA<Done<void>>());
    expect(await w.pairFromOfferText(await app.offer()), isA<Done<String>>());
    expect(await app.acceptMsg1(), isTrue);
    expect(await w.poll(), isA<Done<void>>());
    expect(w.phase, WalletPhase.confirming);
  }

  /// The app's next frame, PairingConfirmed included; null when none waits.
  Future<Event?> raw() async {
    final id = app.session!.pollIds(1).current.single;
    final f = d.take(hexOf(id));
    if (f == null) return null;
    d.frames.remove(hexOf(id));
    return app.session!.receive(Fetched(id: id, frame: f));
  }

  /// The ids the app reads next.
  Future<List<Uint8List>> appIds(int n) async => app.session!.pollIds(n).current.take(n).toList();

  Future<Event?> next() => app.nextEvent(tries: 1);
  Future<PaymentResult> result() async => (await next() as EventPaymentResult).result;
  Future<SwapPaymentResult> swapResult() async => (await next() as EventSwapPaymentResult).result;

  Future<RequestStatusAnswer> status(Uint8List id) async {
    await app.queryRequest(id);
    await poll();
    return (await next() as EventRequestStatus).answer;
  }

  Future<void> poll() async => expect(await w.poll(), isA<Done<void>>());

  Future<Uint8List> ask({int? expires}) =>
      app.request([const PaymentSpec(address: orchardUa2, amountZat: 1000, label: null)], expires: expires);
}

Future<Pair> pair() async {
  final p = Pair();
  await p.handshake();
  expect(await p.w.confirm(), isA<Done<HandoffReturn?>>());
  expect(await p.next(), isNull);
  expect(p.app.session!.info().walletConfirmed, isTrue);
  addTearDown(() {
    p.w.dispose();
    p.app.close();
  });
  return p;
}

SigningBar? barOf(Outcome<void> o) => o is Refused<void> ? (o.cause as SigningRefused).bar : null;

void main() {
  setUpAll(loadHostLibrary);

  test('a wallet that declares lifecycle needs an answer for requests that end by themselves', () {
    WalletConnector make({required bool lifecycle, RecordedAnswerHandler? recorded}) => WalletConnector(
          wallet: WalletHello(
              walletName: 'K', network: Network.test, multiRecipient: true, nu63: true, queries: true,
              maxPayments: 0, swaps: false, handoffReturn: false, lifecycle: lifecycle),
          store: MemoryWalletStore(),
          requestStatus: (_) async => const RequestReport.inDoubt(),
          txStatus: (_) async => const [],
          recordedAnswer: recorded,
        );
    expect(() => make(lifecycle: true), throwsArgumentError);
    make(lifecycle: false).dispose();
    make(lifecycle: true, recorded: (_, reason) async => (answer: NotBuilt(reason), deposit: null)).dispose();
  });

  group('PairingConfirmed (§6.7)', () {
    test('goes first, and nothing of the session is read before it is stored', () async {
      final p = Pair();
      await p.handshake();
      await p.app.startRekey(); // the app has finished the handshake: its offer waits
      p.d
        ..gets.clear()
        ..putsFail = true;
      expect(await p.w.confirm(), isA<Done<HandoffReturn?>>());
      expect((p.w.phase, p.w.outboxLength), (WalletPhase.paired, 1));
      expect(await p.w.poll(), isA<Deferred<void>>());
      expect(await p.w.revoke(), isA<Deferred<void>>().having((_) => p.d.gets, 'gets', isEmpty));
      p.w.dispose();

      final q = Pair();
      await q.handshake();
      await q.app.startRekey();
      q.d
        ..gets.clear()
        ..putsFail = true;
      await q.w.confirm();
      await q.restart();
      expect(await q.w.poll(), isA<Deferred<void>>());
      expect((q.d.gets.length, q.w.epoch), (0, 0));
      q.d.putsFail = false;
      await q.poll();
      expect(q.w.epoch, 1);
      expect(await q.raw(), isA<EventPairingConfirmed>());
      expect(await q.raw(), isA<EventRekeyed>());
      q.w.dispose();
    });

    test('a wallet that declines sends Revoke alone', () async {
      final p = Pair();
      await p.handshake();
      expect(await p.w.reject(), isA<Done<void>>());
      expect(p.d.puts, hasLength(2), reason: 'message 1 and the Revoke');
      expect(await p.raw(), isA<EventRevoked>());
    });

    test('a confirm the store refuses sends nothing; a retry or a decline leaves no gap', () async {
      for (final decline in [false, true]) {
        final p = Pair();
        await p.handshake();
        final puts = p.d.puts.length;
        p.store.fail = true;
        expect(await p.w.confirm(), isA<Refused<HandoffReturn?>>());
        expect((p.w.phase, p.w.outboxLength, p.d.puts.length), (WalletPhase.confirming, 0, puts));
        p.store.fail = false;
        expect(await (decline ? p.w.reject() : p.w.confirm()), isA<Done<void>>());
        expect(await p.raw(), decline ? isA<EventRevoked>() : isA<EventPairingConfirmed>());
        p.w.dispose();
      }
    });
  });

  group('the gate before signing', () {
    test('passes once, and is kept across a restart', () async {
      final p = await pair();
      final id = await p.ask();
      final swap = await p.app.requestSwap(usdc);
      await p.poll();
      for (final r in [id, swap]) {
        expect(p.w.signingBar(r), isNull);
        expect(await p.w.markSigning(r), isA<Done<void>>());
        expect(barOf(await p.w.markSigning(r)), SigningBar.begun);
      }
      await p.restart();
      for (final r in [id, swap]) {
        expect(barOf(await p.w.markSigning(r)), SigningBar.begun);
      }
      expect(p.w.lastError, isNull);
    });

    test('refuses a request answered or never received', () async {
      final p = await pair();
      final id = await p.ask();
      await p.poll();
      await p.w.answer(id, const Declined());
      expect(barOf(await p.w.markSigning(id)), SigningBar.answered);
      expect(barOf(await p.w.markSigning(Uint8List(16))), SigningBar.answered);
    });

    test('refuses a request past its end time, and not one at it', () async {
      final p = await pair();
      final late_ = await p.ask(expires: p.now + 10);
      final onTime = await p.ask(expires: p.now + 11);
      final swap = await p.app.requestSwap(usdc.copyWith(expires: p.now + 10));
      await p.poll();
      p.now += 11;
      expect(barOf(await p.w.markSigning(late_)), SigningBar.expired);
      expect(barOf(await p.w.markSigning(swap)), SigningBar.expired);
      expect(await p.w.markSigning(onTime), isA<Done<void>>());
    });

    test('refuses a request withdrawn while the approval was on screen', () async {
      final p = await pair();
      final ids = [await p.ask(), await p.app.requestSwap(usdc)];
      final other = await p.ask();
      await p.poll();
      for (final id in ids) {
        await p.app.withdraw(id);
        // approved while the poll that reads the withdrawal is under way
        final poll = p.w.poll();
        final gate = p.w.markSigning(id);
        await poll;
        expect(barOf(await gate), SigningBar.withdrawn);
      }
      expect(await p.w.markSigning(other), isA<Done<void>>());
    });

    test('refuses a request whose withdrawal was read by a poll cut short for the approval', () async {
      final p = await pair();
      final ids = [await p.ask(), await p.app.requestSwap(usdc)];
      await p.poll();
      for (final id in ids) {
        await p.app.withdraw(id);
        p.now += WalletConnector.shortPollEvery; // several ids in one round
        final poll = p.w.poll();
        final gate = p.w.markSigning(id);
        await poll;
        expect(barOf(await gate), SigningBar.withdrawn);
        expect((p.w.requests.length, p.w.swapRequests.length), (0, id == ids[0] ? 1 : 0));
      }
      await p.poll();
      expect((await p.result()).reason, requestWithdrawnReason);
      expect((await p.swapResult()).reason, requestWithdrawnReason);
    });

    test('refuses every request once the pairing ended, from either side', () async {
      for (final byApp in [true, false]) {
        final p = await pair();
        final id = await p.ask();
        await p.poll();
        if (byApp) {
          await p.app.revoke();
          await p.poll();
        } else {
          await p.w.revoke();
        }
        expect(p.w.phase, WalletPhase.idle);
        expect(barOf(await p.w.markSigning(id)), SigningBar.ended);
      }
    });

    test('does not pass when the mark cannot be stored; passes once it can', () async {
      final p = await pair();
      final id = await p.ask();
      await p.poll();
      p.store.fail = true;
      final o = await p.w.markSigning(id);
      expect((o as Refused).cause, isA<StateError>());
      expect(p.w.requests.single.signing, isFalse);
      p.store.fail = false;
      expect(await p.w.markSigning(id), isA<Done<void>>());
    });
  });

  group('a request that ends before signing', () {
    for (final (name, how) in [('expired', SigningBar.expired), ('withdrawn', SigningBar.withdrawn)]) {
      final reason = how == SigningBar.expired ? requestExpiredReason : requestWithdrawnReason;

      Future<void> end(Pair p, Uint8List id) async {
        if (how == SigningBar.expired) {
          p.now += 3601;
        } else {
          await p.app.withdraw(id);
        }
      }

      test('$name: answered not built, off the list, and later queries say the same', () async {
        final p = await pair();
        final id = await p.ask();
        await p.poll();
        await end(p, id);
        if (how == SigningBar.expired) expect(p.w.requests, isEmpty, reason: 'before any poll');
        await p.poll();
        expect((p.w.requests.length, p.w.signingBar(id)), (0, how));
        final r = await p.result();
        expect((r.status, r.reason), (ResultStatus.notBuilt, reason));
        expect((await p.status(id)).state, RequestState.notBuilt);
        // a swap is answered with a swap result
        final swap = await p.app.requestSwap(usdc);
        await p.poll();
        await end(p, swap);
        await p.poll();
        expect((await p.swapResult()).status, ResultStatus.notBuilt);
        expect(await p.next(), isNull);
      });

      test('$name after the person declined: answered declined', () async {
        final p = await pair();
        final id = await p.ask();
        await p.poll();
        p.records[hexOf(id)] = (answer: const Declined('no'), deposit: null); // recorded, not yet sent
        await end(p, id);
        await p.poll();
        expect((await p.result()).status, ResultStatus.declined);
      });

      test('$name after signing began: nothing changes', () async {
        final p = await pair();
        final id = await p.ask();
        await p.poll();
        expect(await p.w.markSigning(id), isA<Done<void>>());
        await end(p, id);
        await p.poll();
        await p.restart();
        await p.poll();
        expect((p.w.requests.length, await p.next()), (1, null));
        expect(await p.w.answer(id, Broadcast(txid)), isA<Done<void>>());
        expect((await p.result()).status, ResultStatus.broadcast);
      });

      test('$name offline: the mark survives a restart and the answer goes out later', () async {
        final p = await pair();
        final id = await p.ask();
        await p.poll();
        await end(p, id);
        p.d.putsFail = true;
        expect(await p.w.poll(), isA<Deferred<void>>());
        await p.restart();
        expect(p.w.requests, isEmpty);
        p.d.putsFail = false;
        await p.poll();
        expect((await p.result()).status, ResultStatus.notBuilt);
      });
    }

    test('a withdrawal of an answered request is ignored; one never received is unknown and final', () async {
      final p = await pair();
      final id = await p.ask();
      await p.poll();
      final done = p.app.withdraw; // sealed before the app reads the result
      await p.w.answer(id, Broadcast(txid));
      await done(id);
      await p.poll();
      expect((await p.result()).status, ResultStatus.broadcast);
      expect(await p.next(), isNull);

      final sent = p.app.session!.requestPayment(
          [const PaymentSpec(address: orchardUa2, amountZat: 5, label: null)], p.now + 60);
      await p.app.withdraw(sent.requestId);
      p.now += WalletConnector.shortPollEvery;
      await p.poll();
      expect((await p.status(sent.requestId)).state, RequestState.unknown);
      p.d.put(sent.outgoing.id, sent.outgoing.frame); // it arrives after all
      p.now += WalletConnector.shortPollEvery;
      await p.poll();
      expect(p.w.requests, isEmpty);
    });
  });

  group('request status (§6.4, §6.7)', () {
    test('waiting while undecided, then what the record says', () async {
      final p = await pair();
      final id = await p.ask();
      await p.poll();
      final a = await p.status(id);
      expect((a.state, a.height, a.swap), (RequestState.waiting, 0, null));
      expect(a.txid, Uint8List(32));
      expect(p.w.requests, hasLength(1), reason: 'a query decides nothing');
      p.records[hexOf(id)] = (answer: const Declined(), deposit: null);
      expect((await p.status(id)).state, RequestState.declined);
      p.recordsReadable = false;
      expect((await p.status(id)).state, RequestState.builtUnsent);
    });

    test('not waiting once signing began', () async {
      final p = await pair();
      final id = await p.ask();
      await p.poll();
      await p.w.markSigning(id);
      expect((await p.status(id)).state, RequestState.builtUnsent);
    });

    test('an expired request answers as its result says, and the result is sent first', () async {
      final p = await pair();
      final id = await p.ask(expires: p.now + 5);
      await p.poll();
      await p.app.queryRequest(id);
      p.now += 6;
      await p.poll();
      expect((await p.result()).status, ResultStatus.notBuilt);
      expect((await p.next() as EventRequestStatus).answer.state, RequestState.notBuilt);
    });

    test('a withdrawal and a query read in one round: the result first, then the same answer', () async {
      final p = await pair();
      final id = await p.ask();
      await p.poll();
      await p.app.withdraw(id);
      await p.app.queryRequest(id);
      p.now += WalletConnector.shortPollEvery;
      await p.poll();
      expect((await p.result()).status, ResultStatus.notBuilt);
      expect((await p.next() as EventRequestStatus).answer.state, RequestState.notBuilt);
    });

    test('a swap carries the details its result carried; details the core refuses are left out', () async {
      final p = await pair();
      final id = await p.app.requestSwap(usdc);
      await p.poll();
      p.records[hexOf(id)] = (answer: Broadcast(txid), deposit: deposit);
      await p.w.answerSwap(id, Broadcast(txid), deposit: deposit);
      final r = await p.swapResult();
      expect((r.provider, r.depositAddress, r.depositMemo, r.reference, r.quoted),
          (deposit.provider, deposit.depositAddress, '', 'ref-1', '7.1834'));
      final s = (await p.status(id)).swap!;
      expect((s.provider, s.depositAddress, s.depositMemo, s.reference, s.quoted),
          (deposit.provider, deposit.depositAddress, '', 'ref-1', '7.1834'));
      p.report = RequestReport(RequestState.mined,
          txid: txid, height: 7, deposit: const SwapDeposit(provider: 'has space', depositAddress: 't1x'));
      final bare = await p.status(id);
      expect((bare.state, bare.height, bare.swap), (RequestState.mined, 7, null));
    });
  });

  group('ending the pairing (§5.4)', () {
    test('every request is answered from the record, in order, then Revoke', () async {
      final p = await pair();
      final ids = [for (var i = 0; i < 4; i++) await p.ask()];
      final swaps = [for (var i = 0; i < 3; i++) await p.app.requestSwap(usdc)];
      await p.poll();
      for (final id in [ids[1], ids[2], ids[3], swaps[1], swaps[2]]) {
        expect(await p.w.markSigning(id), isA<Done<void>>());
      }
      p.records
        ..[hexOf(ids[0])] = (answer: const Declined(), deposit: null)
        ..[hexOf(ids[3])] = (answer: Broadcast(txid), deposit: null)
        ..[hexOf(swaps[1])] = (answer: const BuiltUnsent(), deposit: deposit);
      final unread = await p.ask(); // still at the mailbox
      expect(await p.w.revoke(), isA<Done<void>>());
      expect([for (var i = 0; i < 5; i++) await p.result()].map((r) => (hexOf(r.requestId), r.status, r.reason)), [
        (hexOf(ids[0]), ResultStatus.declined, ''),
        (hexOf(ids[1]), ResultStatus.builtUnsent, ''),
        (hexOf(ids[2]), ResultStatus.builtUnsent, ''),
        (hexOf(ids[3]), ResultStatus.broadcast, ''),
        (hexOf(unread), ResultStatus.notBuilt, disconnectedReason),
      ]);
      expect([for (var i = 0; i < 3; i++) await p.swapResult()].map((r) => (r.status, r.provider, r.depositAddress, r.quoted)), [
        (ResultStatus.notBuilt, '', '', ''),
        (ResultStatus.builtUnsent, deposit.provider, deposit.depositAddress, '7.1834'),
        (ResultStatus.builtUnsent, 'unknown', 'unknown', ''),
      ]);
      expect(await p.next(), isA<EventRevoked>());
      expect((p.w.phase, p.store.bytes), (WalletPhase.idle, null));
    });

    test('offline it is stored whole, and goes out in order after a restart', () async {
      final p = await pair();
      final id = await p.ask();
      await p.poll();
      p.d.down = true;
      expect(await p.w.revoke(), isA<Deferred<void>>());
      expect((p.w.phase, p.w.outboxLength), (WalletPhase.idle, 2));
      await p.restart();
      p.d.down = false;
      final ids = [for (final id in await p.appIds(2)) hexOf(id)];
      p.d.putIds.clear();
      await p.poll();
      expect(p.d.putIds, ids, reason: 'the result is stored before the Revoke');
      final r = await p.result();
      expect((hexOf(r.requestId), r.status), (hexOf(id), ResultStatus.notBuilt));
      expect(await p.next(), isA<EventRevoked>());
    });

    test('a record that cannot be read is in doubt, never not built', () async {
      final p = await pair();
      await p.ask();
      await p.poll();
      p.recordsReadable = false;
      await p.w.revoke();
      expect((await p.result()).status, ResultStatus.builtUnsent);
    });
  });

  group('the app revoked with frames unread behind it (§5.4)', () {
    /// A request on screen, then one whose frame the poll that finds the
    /// Revoke reads a moment too soon.
    Future<(Pair, Uint8List)> behind() async {
      final p = await pair();
      final shown = await p.ask();
      await p.poll();
      final before = p.d.frames.keys.toSet();
      await p.ask();
      final late_ = p.d.frames.keys.toSet().difference(before).single;
      await p.app.revoke();
      p.d.late_[late_] = p.d.frames.remove(late_)!;
      p.now += WalletConnector.shortPollEvery;
      return (p, shown);
    }

    test('they are read and dropped, then the session ends', () async {
      final (p, shown) = await behind();
      await p.poll();
      expect((p.w.phase, p.w.ended, p.w.requests.length), (WalletPhase.idle, SessionEnd.byApp, 0));
      expect(p.d.frames, isEmpty);
      expect((barOf(await p.w.markSigning(shown)), p.store.bytes), (SigningBar.ended, null));
      expect(p.d.puts.length, 2, reason: 'message 1 and PairingConfirmed: nothing is answered');
    });

    test('cut short, nothing is offered or signed, across a restart, until they are read', () async {
      final (p, shown) = await behind();
      final real = p.d.late_.values.single;
      p.d.getsLeft = 4; // the round that finds the Revoke; the next is cut
      expect(await p.w.poll(), isA<Deferred<void>>());
      expect(p.d.frames.values.single, same(real));
      for (final again in [false, true]) {
        if (again) await p.restart();
        expect((p.w.phase, p.w.endingByApp, p.w.requests.length), (WalletPhase.paired, true, 0));
        expect(barOf(await p.w.markSigning(shown)), SigningBar.ended);
        expect(await p.w.answer(shown, const Declined()), isA<Refused<void>>());
      }
      p.d.getsLeft = null;
      await p.poll();
      expect((p.w.phase, p.w.ended, p.d.frames.length), (WalletPhase.idle, SessionEnd.byApp, 0));
    });

    test('a request whose key was stored when a later one opened is read too, and never offered', () async {
      final p = await pair();
      Future<String> askHeld() async {
        final before = p.d.frames.keys.toSet();
        await p.ask();
        return p.d.frames.keys.toSet().difference(before).single;
      }

      final held = await askHeld();
      final frame = p.d.frames.remove(held)!;
      await p.ask(); // opens first, so the one before it is a stored key
      p.now += WalletConnector.shortPollEvery;
      await p.poll();
      expect(p.w.requests, hasLength(1));
      await p.app.revoke();
      p.now += WalletConnector.shortPollEvery;
      // stored right after this poll's own read of its id
      p.d.late_[held] = frame;
      // the first round, then one that opens it, then the connection is lost
      final round = 1 + WalletConnector.shortPollWindow;
      p.d.getsLeft = round + WalletConnector.behindRevokeWindow + 1;
      expect(await p.w.poll(), isA<Deferred<void>>());
      expect(p.d.frames.containsKey(held), isFalse, reason: 'read');
      expect((p.w.endingByApp, p.w.requests.length), (true, 0));
      p.d.getsLeft = null;
      await p.poll();
      expect((p.w.phase, p.w.ended), (WalletPhase.idle, SessionEnd.byApp));
    });

    test('the person can disconnect meanwhile: nothing is sent', () async {
      final (p, _) = await behind();
      p.d.getsLeft = 4;
      await p.w.poll();
      final puts = p.d.puts.length;
      expect(await p.w.revoke(), isA<Done<void>>());
      expect((p.w.phase, p.d.puts.length, p.store.bytes), (WalletPhase.idle, puts, null));
    });

    test('found by the disconnect itself, what is behind it is not read', () async {
      final (p, _) = await behind();
      final (puts, gets) = (p.d.puts.length, p.d.gets.length);
      expect(await p.w.revoke(), isA<Done<void>>());
      expect((p.w.phase, p.d.puts.length, p.store.bytes), (WalletPhase.idle, puts, null));
      expect(p.d.gets.length - gets, lessThanOrEqualTo(WalletConnector.shortPollWindow), reason: 'the round that found it');
    });

    test('a Revoke of the previous epoch: the current one is read first', () async {
      final p = await pair();
      await p.poll(); // records the epoch's start
      p.now += 86400; // a rekey is due
      await p.poll();
      expect(await p.next(), isA<EventRekeyed>());
      await p.ask(); // in the epoch the accept began
      await p.app.revoke(); // sealed in the one before (§5.4)
      expect(p.d.frames, hasLength(3), reason: 'the accept, the request, the Revoke');
      await p.poll();
      expect((p.w.phase, p.w.requests.length, p.d.frames.length), (WalletPhase.idle, 0, 0));
    });

    test('an ordinary Revoke still ends the session at once', () async {
      final p = await pair();
      await p.app.revoke();
      p.d.gets.clear();
      await p.poll();
      expect(p.w.phase, WalletPhase.idle);
    });
  });

  test('the previous epoch is read before the current one, whose rekey ends it', () async {
    final p = await pair();
    await p.app.startRekey();
    final before = p.d.frames.keys.toSet();
    await p.ask(); // sealed before the app sees the accept
    final late_ = p.d.frames.keys.toSet().difference(before).single;
    final frame = p.d.frames.remove(late_)!;
    await p.poll();
    expect(p.w.epoch, 1);
    expect(await p.next(), isA<EventRekeyed>());
    p.d.frames[late_] = frame;
    await p.app.startRekey(); // in epoch 1
    await p.poll();
    expect((p.w.epoch, p.w.requests.length), (2, 1));
  });

  group('state', () {
    /// The stored blob as version 5 wrote it.
    void downgrade(Pair p, {String? uri}) {
      final j = jsonDecode(utf8.decode(p.store.bytes!)) as Map<String, dynamic>;
      expect(j['v'], 6);
      j
        ..['v'] = 5
        ..remove('revoke');
      for (final r in (j['requests'] as List).cast<Map<String, dynamic>>()) {
        for (final k in ['expires', 'withdrawn', 'signing', 'complete']) {
          expect(r.containsKey(k), isTrue);
          r.remove(k);
        }
        for (final q in (r['payments'] as List).cast<Map<String, dynamic>>()) {
          q
            ..remove('memo')
            ..remove('message');
        }
        if (uri != null) r['uri'] = '${r['uri']}$uri';
      }
      p.store.bytes = Uint8List.fromList(utf8.encode(jsonEncode(j)));
    }

    test('a version 5 blob is read; a request whose memo it did not keep is not offered', () async {
      for (final (uri, offered) in [(null, 1), ('&memo=YQ', 0), ('&message=hi', 0), ('&label=memo%3D', 1)]) {
        final p = await pair();
        await p.ask();
        await p.poll();
        p.w.dispose();
        downgrade(p, uri: uri);
        p.w = p.connector();
        expect(await p.w.open(), isA<Done<void>>());
        expect(p.w.requests.length, offered, reason: '$uri');
        await p.poll();
        if (offered == 0) expect((await p.result()).status, ResultStatus.notBuilt);
      }
    });

    test('memo, message, end time and owed survive a restart', () {
      final st = WalletState.decode(WalletState(session: Uint8List(1), requests: [
        IncomingRequest(Uint8List(16), 'zcash:a?memo=x', const [
          CheckedPayment(address: 'a', amountZat: 1, label: null, memo: 'two\nlines', message: 'thanks'),
        ], expires: 77),
      ], swapRequests: [
        IncomingSwapRequest(Uint8List(16), usdc.copyWith(expires: 88), withdrawn: true),
      ]).encode());
      final (r, s) = (st.requests.single, st.swapRequests.single);
      expect((r.payments.single.memo, r.payments.single.message, r.expires), ('two\nlines', 'thanks', 77));
      expect((s.payment.expires, s.payment.owed, s.withdrawn, s.signing), (88, '7.25', true, false));
    });
  });
}
