// The records and answers of lib/src/records.dart: pure functions, no
// native library.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/state.dart' show WalletState;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

// CONNECT §6.3 vector: testnet block 280003's v4 transaction, digest
// 3956b54c…bdf064, sent as these bytes (explorer order).
const explorer =
    '64f0bd7fe30ce23753358fe3a2dc835b8fba9c0274c4e2c54a6f73114cb55639';

String reversedHex(String hex) {
  final b = <String>[];
  for (var i = 0; i < hex.length; i += 2) {
    b.add(hex.substring(i, i + 2));
  }
  return b.reversed.join();
}

CheckedPayment pay(String a, int z, [String? label]) =>
    CheckedPayment(address: a, amountZat: z, label: label, memo: null, message: null);

/// Secure storage whose every call takes [lag], as a platform channel
/// does: a read returns what was stored when it started.
class LaggingStrings implements SecretStrings {
  LaggingStrings(this.lag);
  final Duration lag;
  final m = <String, String>{};

  /// The next this many writes throw, as a locked store does.
  int failWrites = 0;

  @override
  Future<String?> read(String key) async {
    final v = m[key];
    await Future<void>.delayed(lag);
    return v;
  }

  @override
  Future<void> write(String key, String value) async {
    await Future<void>.delayed(lag);
    if (failWrites > 0) {
      failWrites--;
      throw StateError('store locked');
    }
    m[key] = value;
  }

  @override
  Future<void> delete(String key) async {
    await Future<void>.delayed(lag);
    m.remove(key);
  }
}

Uint8List id(int n) => Uint8List(32)..[0] = n;

void main() {
  group('settleDoubt (§6.3)', () {
    test('settled as not built keeps what shows a transaction was perhaps signed', () async {
      final w = SigningWindow(from: 1, until: 2, outputs: const [('a', 5)]);
      final now = await settleDoubt(RequestRecord(RecordState.signing, window: w),
          scannedTo: () async => 3, paying: (_) async => const [], claimed: (_) => false);
      expect((now.state, now.neverSigned, now.inDoubt), (RecordState.notBuilt, false, false));
    });

    const window = SigningWindow(from: 100, until: 240, outputs: [('a', 5)]);
    const signing = RequestRecord(RecordState.signing, window: window);
    final (one, two) = ('1' * 64, '2' * 64);
    Future<RequestRecord> settle(RequestRecord r, {int scanned = 241, List<MinedPayment> mined = const [], String? claimed}) =>
        settleDoubt(r, scannedTo: () async => scanned, paying: (_) async => mined, claimed: (t) => t == claimed);

    test('waits for the scan to pass the window', () async {
      expect(await settle(signing, scanned: 240), same(signing));
      expect((await settle(signing)).state, RecordState.notBuilt);
      await expectLater(
          settleDoubt(signing,
              scannedTo: () async => 241, paying: (_) async => throw StateError('unreadable'), claimed: (_) => false),
          throwsStateError);
    });

    test('takes the first payment mined since signing began that is no other request\'s', () async {
      final a = await settle(signing, mined: [(txid: two, height: 130), (txid: one, height: 120)]);
      expect((a.state, a.txid), (RecordState.broadcast, one));
      expect((await settle(signing, mined: [(txid: two, height: 130), (txid: one, height: 120)], claimed: one)).txid, two);
      expect((await settle(signing, mined: [(txid: one, height: 100)])).state, RecordState.notBuilt);
      expect((await settle(signing, mined: [(txid: one, height: 101)])).txid, one);
      // mined past the window's end: the height given before signing was too low
      expect((await settle(signing, mined: [(txid: one, height: 300)])).txid, one);
    });

    test('leaves a record that is not in doubt, or holds no window', () async {
      for (final r in [
        const RequestRecord(RecordState.declined),
        const RequestRecord(RecordState.notBuilt),
        RequestRecord(RecordState.broadcast, txid: one, window: window),
        RequestRecord(RecordState.builtUnsent, txid: one, window: window),
        const RequestRecord(RecordState.signing),
      ]) {
        expect(await settle(r), same(r));
      }
      expect((await settle(const RequestRecord(RecordState.builtUnsent, window: window))).state, RecordState.notBuilt);
    });

    test('the window and quoted survive the store; a swap found keeps its deposit', () async {
      const d = SwapDeposit(provider: 'p', depositAddress: 't1x', quoted: '1.5');
      final back = RequestRecords.decode(RequestRecords({'00': const RequestRecord(RecordState.signing, deposit: d, window: window)}).encode()).byId['00']!;
      expect((back.window!.from, back.window!.until, back.deposit!.quoted), (100, 240, '1.5'));
      expect(back.window!.outputs, [('a', 5)]);
      expect((await settle(back, mined: [(txid: one, height: 120)])).deposit!.depositAddress, 't1x');
      // kept only while no transaction is known
      expect(recordFor(const BuiltUnsent(), window: window).window, same(window));
      expect(recordFor(BuiltUnsent(txid: txidBytes(one)), window: window).window, isNull);
      expect(recordFor(const NotBuilt(''), window: window).window, isNull);
    });
  });

  test('a quoted amount is a plain decimal above zero, or empty (SWAP §2)', () {
    String? problem(String q) => swapDepositProblem(SwapDeposit(provider: 'p', depositAddress: 't1x', quoted: q));
    for (final ok in ['', '7', '0.5', '7.1834', '10', '1.00', '${'9' * 38}.1']) {
      expect(problem(ok), isNull, reason: ok);
    }
    for (final bad in ['0', '0.00', '07', '.5', '5.', '1,5', '1e3', '-1', '+1', ' 1', '1 ', '1\n', '7 USDC', '${'9' * 39}.1']) {
      expect(problem(bad), isNotNull, reason: bad);
    }
  });

  group('txid byte order (§6.3)', () {
    test('an explorer-order id goes out as written; the digest order is its reverse', () {
      final digest = reversedHex(explorer);
      expect(digest, startsWith('3956b54c'));
      expect(digest, endsWith('bdf064'));
      expect(hexOf(txidBytes(explorer)!), explorer);
      expect(hexOf(txidBytes(digest)!), isNot(explorer));
    });

    test('refuses what is not a 32-byte id', () {
      expect(txidBytes(null), isNull);
      expect(txidBytes(explorer.substring(2)), isNull); // 31 bytes
      expect(txidBytes('${explorer}00'), isNull); // 33 bytes
      expect(txidBytes('zz${explorer.substring(2)}'), isNull);
      expect(txidBytes('0' * 64), isNull); // all zero: no transaction
      expect(txidBytes(explorer.toUpperCase()), isNotNull);
    });
  });

  group('outputsMismatch (§6.2 rule 9)', () {
    final req = [pay('a', 1000, 'Alice'), pay('b', 2000)];
    test('the same payments, any order, pass', () {
      expect(outputsMismatch(req, [('b', BigInt.from(2000)), ('a', BigInt.from(1000))]), isNull);
    });
    test('a payment dropped is refused', () {
      expect(outputsMismatch(req, [('a', BigInt.from(1000))]), contains('reads 1'));
    });
    test('a changed amount is refused', () {
      expect(outputsMismatch(req, [('a', BigInt.from(1000)), ('b', BigInt.from(2001))]), isNotNull);
    });
    test('a re-routed payment is refused', () {
      expect(outputsMismatch(req, [('a', BigInt.from(1000)), ('c', BigInt.from(2000))]), isNotNull);
    });
    test('two identical payments are two outputs, not one counted twice', () {
      final twice = [pay('a', 5), pay('a', 5)];
      expect(outputsMismatch(twice, [('a', BigInt.from(5)), ('a', BigInt.from(5))]), isNull);
      expect(outputsMismatch(twice, [('a', BigInt.from(5)), ('a', BigInt.from(6))]), isNotNull);
      expect(outputsMismatch([pay('a', 5), pay('b', 5)], [('a', BigInt.from(5)), ('a', BigInt.from(5))]), isNotNull);
    });

    CheckedPayment memo(String a, String? m) =>
        CheckedPayment(address: a, amountZat: 5, label: null, memo: m, message: null);
    final five = BigInt.from(5);
    test('another memo is refused: changed, dropped, added, or given to another payee', () {
      final asked = [memo('a', 'for lunch'), memo('b', null)];
      for (final memos in [
        ['for dinner', null],
        ['for lunch ', null],
        [null, null],
        ['for lunch', 'x'],
        [null, 'for lunch'],
      ]) {
        expect(outputsMismatch(asked, [('a', five), ('b', five)], memos: memos), contains('memo'), reason: '$memos');
      }
      expect(outputsMismatch(asked, [('b', five), ('a', five)], memos: [null, 'for lunch']), isNull);
    });
    test('payments alike but for the memo are matched whatever their order', () {
      final asked = [memo('a', 'x'), memo('a', 'y'), memo('a', null)];
      final read = [('a', five), ('a', five), ('a', five)];
      expect(outputsMismatch(asked, read, memos: ['y', null, 'x']), isNull);
      expect(outputsMismatch(asked, read, memos: ['y', 'y', null]), contains('memo'));
    });
    test('the same ZIP 302 memo in another form passes; without memos none is compared', () {
      final asked = [memo('a', 'line one\nline two'), memo('b', null)];
      final read = [('a', five), ('b', five)];
      expect(outputsMismatch(asked, read, memos: ['line one\nline two${'\u0000' * 40}', '']), isNull);
      expect(outputsMismatch(asked, read, memos: ['line one\nline two', '\u0000' * 512]), isNull);
      expect(outputsMismatch(asked, read), isNull);
      expect(() => outputsMismatch(asked, read, memos: ['line one\nline two']), throwsArgumentError);
    });
  });

  group('answerForSend (§6.3)', () {
    test('broadcast with its id', () {
      final a = answerForSend(SendEnd.broadcast, txid: explorer);
      expect(a, isA<Broadcast>());
      expect(hexOf((a as Broadcast).txid), explorer);
    });
    test('a broadcast whose id is unreadable is in doubt, not sent', () {
      expect(answerForSend(SendEnd.broadcast, txid: null), isA<BuiltUnsent>());
      final a = answerForSend(SendEnd.broadcast, txid: 'nope') as BuiltUnsent;
      expect(a.txid, isNull);
    });
    test('stored, not sent, carries its id', () {
      final a = answerForSend(SendEnd.storedNotSent, txid: explorer, reason: 'x') as BuiltUnsent;
      expect(hexOf(a.txid!), explorer);
    });
    test('only a stop before signing is notBuilt', () {
      expect(answerForSend(SendEnd.beforeSigning, reason: 'Insufficient balance'), isA<NotBuilt>());
    });
    test('reasons are cut to 200 bytes on a character boundary', () {
      final a = answerForSend(SendEnd.beforeSigning, reason: 'é' * 150) as NotBuilt;
      expect(a.reason.length, 100); // 2 bytes each
    });
    test('every character barred from shown text becomes a space; marks scripts need stay', () {
      const barred = [
        0x00, 0x0A, 0x1F, 0x7F, 0x85, 0x9F, 0xAD, 0x180E, 0x200B, 0x2028, 0x2029, //
        0x202A, 0x202E, 0x2060, 0x2064, 0x2066, 0x2069, 0xFEFF, 0xFFF9, 0xFFFB, 0xE0000, 0xE007F,
        0x34F, 0x2065, 0x3164, 0x180B, 0xFE0F, 0xE0100,
      ];
      for (final c in barred) {
        expect(clipReason('a${String.fromCharCode(c)}b'), 'a b', reason: c.toRadixString(16));
      }
      const kept = 'ab\u061C\u200C\u200D\u200E\u200F\u00A0\u2070é😀 \u2764\uFE0F 1\uFE0F\u20E3 \u8FBB\u{E0101}';
      expect(clipReason(kept), kept);
    });
    test('a reason is what the core\'s shown-text cases allow', () {
      final v = jsonDecode(File('../../core/tests/vectors/shown-text.json').readAsStringSync()) as Map<String, dynamic>;
      final cases = (v['cases'] as List).cast<Map<String, dynamic>>();
      expect(cases.map((c) => c['characters']).toSet(), {true, false});
      for (final c in cases) {
        final text = c['text'] as String;
        final clipped = clipReason(text);
        expect(clipped == text, c['characters'], reason: '${c['why']}');
        expect(clipReason(clipped), clipped, reason: '${c['why']}');
      }
      for (final [int from, int to] in (v['always_barred'] as List).map((r) => (r as List).cast<int>())) {
        for (var r = from; r <= to; r++) {
          expect(clipReason('a${String.fromCharCode(r)}b'), 'a b', reason: r.toRadixString(16));
        }
        for (final r in [from - 1, to + 1]) {
          if (r < 0) continue;
          final s = 'a${String.fromCharCode(r)}b';
          final listed = [...v['always_barred'] as List, ...v['variation_selectors'] as List]
              .any((e) => r >= (e as List)[0] && r <= e[1]);
          expect(clipReason(s) == s, !listed, reason: r.toRadixString(16));
        }
      }
    });
  });

  group('swapDepositProblem (SWAP §2)', () {
    const addr = 't1ZGyMmS4GN1CmUixCXrKgpfB7RuUDGsrRe';
    test('the bounds the result carries pass', () {
      expect(swapDepositProblem(const SwapDeposit(provider: 'p', depositAddress: addr)), isNull);
      expect(
          swapDepositProblem(SwapDeposit(
              provider: 'p' * 64, depositAddress: 'a' * 128, depositMemo: 'm' * 128, reference: 'r' * 128)),
          isNull);
    });
    test('empty, too long, a space or non-ASCII in any field is refused', () {
      for (final d in [
        const SwapDeposit(provider: '', depositAddress: addr),
        SwapDeposit(provider: 'p' * 65, depositAddress: addr),
        const SwapDeposit(provider: 'near intents', depositAddress: addr),
        const SwapDeposit(provider: 'p', depositAddress: ''),
        SwapDeposit(provider: 'p', depositAddress: 'a' * 129),
        const SwapDeposit(provider: 'p', depositAddress: '$addr\n'),
        SwapDeposit(provider: 'p', depositAddress: addr, depositMemo: 'm' * 129),
        const SwapDeposit(provider: 'p', depositAddress: addr, depositMemo: 'é'),
        SwapDeposit(provider: 'p', depositAddress: addr, reference: 'r' * 129),
        const SwapDeposit(provider: 'p', depositAddress: addr, reference: 'a\u007F'),
      ]) {
        expect(swapDepositProblem(d), isNotNull, reason: '${d.provider} ${d.depositAddress} ${d.depositMemo} ${d.reference}');
      }
    });
  });

  group('records', () {
    test('every answer round-trips through its record', () {
      final id = Uint8List(16)..[0] = 7;
      final answers = <Answer>[
        Broadcast(txidBytes(explorer)!),
        const Declined('no'),
        const NotBuilt('funds'),
        BuiltUnsent(txid: txidBytes(explorer), reason: 'timeout'),
        const BuiltUnsent(),
      ];
      for (final a in answers) {
        final all = RequestRecords({hexOf(id): recordFor(a)});
        final back = RequestRecords.decode(all.encode())[id]!;
        final again = answerFromRecord(back);
        expect(again.runtimeType, a.runtimeType);
      }
    });
    test('a request left signing is answered builtUnsent with no id', () {
      final a = answerFromRecord(const RequestRecord(RecordState.signing));
      expect(a, isA<BuiltUnsent>());
      expect((a as BuiltUnsent).txid, isNull);
    });
    test('a blob of another version is refused, not read as empty', () {
      expect(() => RequestRecords.decode('{"v":2,"r":{}}'), throwsFormatException);
      expect(() => RequestRecords.decode('junk'), throwsFormatException);
    });

    test('every malformed blob is a FormatException, never read as fewer records', () {
      for (final bad in [
        '{"r":{}}', // no version
        '{"v":"1","r":{}}', // version as text
        '{"v":0,"r":{}}', // below
        '[]', // not an object
        '', // empty
        '{"v":1}', // no records
        '{"v":1,"r":{"aa":{"s":"paid"}}}', // unknown state
        '{"v":1,"r":{"aa":{"s":"broadcast","d":"t1x"}}}', // deposit not an object
        '{"v":1,"r":{"aa":{"s":"broadcast","d":{"p":"x"}}}}', // deposit without address
      ]) {
        expect(() => RequestRecords.decode(bad), throwsFormatException, reason: bad);
      }
    });

    test('an honest v1 blob with and without optional fields reads back', () {
      final r = RequestRecords.decode('{"v":1,"r":{}}');
      expect(r.byId, isEmpty);
      final one = RequestRecords.decode(
          '{"v":1,"r":{"aa":{"s":"signing","d":{"p":"near-intents","a":"t1x"}},"bb":{"s":"declined"}}}');
      expect(one.byId['aa']!.deposit!.depositMemo, '');
      expect(one.byId['bb']!.state, RecordState.declined);
      expect(RequestRecords.decode(one.encode()).encode(), one.encode());
    });
  });

  group('requestReport (§6.4)', () {
    Future<Map<String, HistoryTx>> h(Map<String, HistoryTx> m) async => m;
    const mined = HistoryTx(minedHeight: 120, expired: false, balanceDelta: -3000);
    const waiting = HistoryTx(minedHeight: 0, expired: false, balanceDelta: -3000);
    const expired = HistoryTx(minedHeight: 0, expired: true, balanceDelta: -3000);
    const sent = RequestRecord(RecordState.broadcast, txid: explorer);
    const unsent = RequestRecord(RecordState.builtUnsent, txid: explorer);

    test('no record: unknown', () async {
      expect((await requestReport(null, () => h({}))).state, RequestState.unknown);
    });
    test('declined and notBuilt are said without reading history', () async {
      Future<Map<String, HistoryTx>> boom() async => throw StateError('unread');
      expect((await requestReport(const RequestRecord(RecordState.declined), boom)).state,
          RequestState.declined);
      expect((await requestReport(const RequestRecord(RecordState.notBuilt), boom)).state,
          RequestState.notBuilt);
    });
    test('signing: builtUnsent, no id', () async {
      final r = await requestReport(const RequestRecord(RecordState.signing), () => h({}));
      expect(r.state, RequestState.builtUnsent);
      expect(r.txid, isNull);
    });
    test('mined, with height', () async {
      final r = await requestReport(sent, () => h({explorer: mined}));
      expect((r.state, r.height, hexOf(r.txid!)), (RequestState.mined, 120, explorer));
    });
    test('expired', () async {
      expect((await requestReport(sent, () => h({explorer: expired}))).state, RequestState.expired);
    });
    test('waiting: broadcast only when the broadcast was recorded', () async {
      expect((await requestReport(sent, () => h({explorer: waiting}))).state, RequestState.broadcast);
      expect((await requestReport(unsent, () => h({explorer: waiting}))).state, RequestState.builtUnsent);
    });
    test('not in history: builtUnsent with the id', () async {
      final r = await requestReport(sent, () => h({}));
      expect((r.state, hexOf(r.txid!)), (RequestState.builtUnsent, explorer));
    });
    test('a history that cannot be read throws (the connector answers in doubt)', () async {
      await expectLater(requestReport(sent, () async => throw StateError('db')), throwsStateError);
    });
  });

  group('txReports (§6.5)', () {
    final id = txidBytes(explorer)!;
    final other = Uint8List(32)..[0] = 1;
    test('not scanned to the tip: unread for every id, never absent', () {
      final r = txReports([id, other], fullyScanned: false, history: {
        explorer: const HistoryTx(minedHeight: 5, expired: false, balanceDelta: 10),
      });
      expect(r.map((t) => t.state), [TxState.unread, TxState.unread]);
    });
    test('scanned: absent, mined with what it brought', () {
      final r = txReports([id, other], fullyScanned: true, history: {
        explorer: const HistoryTx(minedHeight: 5, expired: false, balanceDelta: 10),
      });
      expect(r.map((t) => t.state), [TxState.mined, TxState.absent]);
      expect((r[0].height, r[0].receivedZat, r[1].receivedZat), (5, 10, 0));
    });
    test('a send of ours brings nothing; waiting and expired', () {
      expect(txReports([id], fullyScanned: true, history: {
        explorer: const HistoryTx(minedHeight: 0, expired: false, balanceDelta: -10),
      }).single, isA<TxReport>().having((t) => (t.state, t.receivedZat), 's', (TxState.waiting, 0)));
      expect(txReports([id], fullyScanned: true, history: {
        explorer: const HistoryTx(minedHeight: 0, expired: true, balanceDelta: 4),
      }).single.state, TxState.expired);
    });
  });

  group('RecordStore: put and clear take turns', () {
    const lag = Duration(milliseconds: 20);
    const signing = RequestRecord(RecordState.signing);
    const declined = RequestRecord(RecordState.declined);

    test('two puts at once both persist', () async {
      final store = RecordStore(LaggingStrings(lag), 'k');
      await Future.wait([store.put(id(1), signing), store.put(id(2), declined)]);
      final all = await store.load();
      expect(all[id(1)]?.state, RecordState.signing);
      expect(all[id(2)]?.state, RecordState.declined);
    });

    test('five puts at once all persist; a later put of one id replaces it', () async {
      final store = RecordStore(LaggingStrings(lag), 'k');
      await Future.wait([for (var i = 1; i <= 5; i++) store.put(id(i), signing)]);
      await store.put(id(3), declined);
      final all = await store.load();
      expect(all.byId, hasLength(5));
      expect([for (var i = 1; i <= 5; i++) all[id(i)]?.state],
          [RecordState.signing, RecordState.signing, RecordState.declined, RecordState.signing, RecordState.signing]);
    });

    test('a clear runs after the puts before it and before the puts after it', () async {
      final store = RecordStore(LaggingStrings(lag), 'k');
      final before = store.put(id(1), signing);
      final clear = store.clear();
      final after = store.put(id(2), declined);
      await Future.wait([before, clear, after]);
      final all = await store.load();
      expect(all[id(1)], isNull);
      expect(all[id(2)]?.state, RecordState.declined);
    });

    test('a put that fails is reported to its caller and the next put still runs', () async {
      final s = LaggingStrings(lag)..failWrites = 1;
      final store = RecordStore(s, 'k');
      final bad = store.put(id(1), signing);
      final good = store.put(id(2), declined);
      await expectLater(bad, throwsStateError);
      await good;
      final all = await store.load();
      expect(all[id(1)], isNull);
      expect(all[id(2)]?.state, RecordState.declined);
    });

    group('records of requests never signed are bounded', () {
      const kept = RequestRecords.unsignedKept;
      Uint8List wide(int n) => Uint8List(16)..buffer.asByteData().setUint32(0, n);
      final window = SigningWindow(from: 1, until: 2, outputs: const [('a', 5)]);
      final signed = <String, RequestRecord>{
        's1': const RequestRecord(RecordState.signing),
        's2': const RequestRecord(RecordState.builtUnsent, reason: 'x'),
        's3': const RequestRecord(RecordState.broadcast, txid: explorer),
        // settled as not built once nothing signed could be mined any more
        's4': RequestRecord(RecordState.notBuilt, window: window),
      };

      /// A store holding the signed records first, then [n] declined ones.
      Future<(RecordStore, LaggingStrings)> full(int n, {Set<int> pending = const {}}) async {
        final s = LaggingStrings(Duration.zero);
        final ids = {for (final p in pending) hexOf(wide(p))};
        await s.write('k', RequestRecords({...signed, for (var i = 0; i < n; i++) hexOf(wide(i)): declined}).encode());
        return (RecordStore(s, 'k', pending: ids.contains), s);
      }

      test('the oldest go; none that may stand for a transaction does, however old', () async {
        final (store, _) = await full(kept);
        expect((await store.load()).byId, hasLength(kept + 4));
        await store.put(wide(kept), declined);
        await store.putIfAbsent(wide(kept + 1), const RequestRecord(RecordState.notBuilt, reason: 'expired'));
        final all = await store.load();
        expect(all.byId, hasLength(kept + 4));
        expect([for (final i in [0, 1]) all[wide(i)]], [null, null]);
        expect([for (final i in [2, kept, kept + 1]) all[wide(i)]?.state],
            [RecordState.declined, RecordState.declined, RecordState.notBuilt]);
        expect(all.byId.keys, containsAll(signed.keys));
      });

      test('a request that still waits for its result keeps its record', () async {
        final (store, _) = await full(kept, pending: {0});
        await store.put(wide(kept), declined);
        await store.put(wide(kept + 1), declined);
        final all = await store.load();
        expect((all[wide(0)]?.state, all[wide(1)]), (RecordState.declined, null));
      });

      test('a signing that ended unsigned counts from when it ended', () async {
        final (store, _) = await full(0);
        await store.put(wide(0), RequestRecord(RecordState.signing, window: window));
        for (final n in [1, 2]) {
          await store.put(wide(n), declined);
        }
        await store.put(wide(0), const RequestRecord(RecordState.notBuilt));
        expect((await store.load()).byId.keys.last, hexOf(wide(0)));
      });

      test('a store of an earlier version past the bound shrinks at the next decision', () async {
        final (store, s) = await full(kept + 500);
        final before = (await s.read('k'))!.length;
        await store.put(wide(9999), declined);
        expect((await store.load()).byId, hasLength(kept + 4));
        expect((await s.read('k'))!.length, lessThan(before));
      });
    });

    test('one put alone persists', () async {
      final store = RecordStore(LaggingStrings(Duration.zero), 'k');
      await store.put(id(7), declined);
      expect((await store.load())[id(7)]?.state, RecordState.declined);
    });
  });

  group('a stored blob that cannot be read is refused without its text', () {
    const marker = 'c2VjcmV0LXNlc3Npb24';
    String messageOf(Object e) => '${(e as FormatException).message} $e ${e.source}';

    test('request records', () {
      for (final blob in [
        '{"v":1,"r":{"$marker"',
        '{"v":1,"r":{"aa":{"s":"$marker"}}}',
        '{"v":1,"r":{"aa":{"s":"signing","d":"$marker"}}}',
        '{"v":1,"r":{"aa":{"s":"signing","t":["$marker"]}}}',
        marker,
        '{"v":2,"x":"$marker"}',
      ]) {
        Object? caught;
        try {
          RequestRecords.decode(blob);
        } on Object catch (e) {
          caught = e;
        }
        expect(caught, isA<FormatException>(), reason: blob);
        expect(messageOf(caught!), isNot(contains(marker)), reason: blob);
      }
      // A blob this version wrote still reads.
      final ok = RequestRecords({'aa': const RequestRecord(RecordState.declined)}).encode();
      expect(RequestRecords.decode(ok).byId['aa']?.state, RecordState.declined);
    });

    test('connector state', () {
      for (final blob in [
        '{"v":4,"session":"$marker',
        '{"v":4,"session":"$marker!"}',
        '{"v":4,"session":["$marker"]}',
        marker,
        '{"v":9,"x":"$marker"}',
      ]) {
        Object? caught;
        try {
          WalletState.decode(Uint8List.fromList(utf8.encode(blob)));
        } on Object catch (e) {
          caught = e;
        }
        expect(caught, isA<FormatException>(), reason: blob);
        expect(messageOf(caught!), isNot(contains(marker)), reason: blob);
      }
      Object? notUtf8;
      try {
        WalletState.decode(Uint8List.fromList([0x7b, 0xff, 0xfe]));
      } on Object catch (e) {
        notUtf8 = e;
      }
      expect(notUtf8, isA<FormatException>());
      expect((notUtf8! as FormatException).source, isNull);
    });
  });
}
