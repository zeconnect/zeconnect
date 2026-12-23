// The records and answers of lib/src/records.dart: pure functions, no
// native library.
import 'dart:typed_data';

import 'dart:convert';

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
      ];
      for (final c in barred) {
        expect(clipReason('a${String.fromCharCode(c)}b'), 'a b', reason: c.toRadixString(16));
      }
      const kept = 'ab\u061C\u200C\u200D\u200E\u200F\u00A0\u2065\u2070é😀';
      expect(clipReason(kept), kept);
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
