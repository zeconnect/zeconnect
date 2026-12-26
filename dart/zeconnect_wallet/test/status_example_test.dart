// The README's status queries (example/lib/status.dart), for every state a
// request's record can be in and every way its transaction can stand in the
// wallet's history (CONNECT §6.4, §6.5). No native library.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

// The example is its own package; this runs its file against this one.
// ignore: avoid_relative_lib_imports
import '../example/lib/status.dart';

class Wallet implements MyStatusWallet {
  Wallet({this.record, this.tx, this.readable = true, this.scanned = true});
  final RequestRecord? record;
  final HistoryTx? tx;
  final bool readable;
  final bool scanned;

  @override
  Future<RequestRecord?> recordOf(Uint8List requestId) async => record;
  @override
  Future<Map<String, HistoryTx>> history() async =>
      readable ? {hexOf(txid): ?tx} : throw StateError('locked');
  @override
  Future<bool> fullyScanned() async => scanned;
}

final txid = Uint8List.fromList(List.filled(32, 7));
final requestId = Uint8List(16);

HistoryTx tx({int height = 0, bool expired = false, int delta = -5}) =>
    HistoryTx(minedHeight: height, expired: expired, balanceDelta: delta);

void main() {
  const deposit = SwapDeposit(provider: 'p', depositAddress: 't1', depositMemo: '', reference: 'r');
  final sent = recordFor(Broadcast(txid)), unsent = recordFor(BuiltUnsent(txid: txid, reason: 'timed out'));
  for (final (what, record, history, want, height) in [
    ('nothing recorded', null, null, RequestState.unknown, 0),
    ('declined', recordFor(const Declined()), null, RequestState.declined, 0),
    ('not built', recordFor(const NotBuilt('no funds')), null, RequestState.notBuilt, 0),
    ('still being signed', const RequestRecord(RecordState.signing), null, RequestState.builtUnsent, 0),
    ('built, no id known', recordFor(const BuiltUnsent(reason: 'stopped')), tx(), RequestState.builtUnsent, 0),
    ('broadcast failed, not in the history', unsent, null, RequestState.builtUnsent, 0),
    ('broadcast failed, unmined in the history', unsent, tx(), RequestState.builtUnsent, 0),
    ('broadcast failed, mined all the same', unsent, tx(height: 9), RequestState.mined, 9),
    ('broadcast failed, expired', unsent, tx(expired: true), RequestState.expired, 0),
    ('broadcast, not in the history', sent, null, RequestState.builtUnsent, 0),
    ('broadcast, unmined', sent, tx(), RequestState.broadcast, 0),
    ('broadcast, mined', sent, tx(height: 9), RequestState.mined, 9),
    ('broadcast, expired', sent, tx(expired: true), RequestState.expired, 0),
  ]) {
    test('a request: $what', () async {
      final r = await myRequestStatus(Wallet(record: record, tx: history), requestId);
      expect((r.state, r.height), (want, height));
    });
  }

  test('a swap answers its deposit, signed or still being signed', () async {
    for (final rec in [
      const RequestRecord(RecordState.signing, deposit: deposit),
      recordFor(BuiltUnsent(txid: txid, reason: ''), deposit: deposit),
      recordFor(Broadcast(txid), deposit: deposit),
    ]) {
      expect((await myRequestStatus(Wallet(record: rec, tx: tx()), requestId)).deposit, deposit);
    }
  });

  test('a history that cannot be read throws, which the connector answers in doubt', () {
    expect(myRequestStatus(Wallet(record: sent, readable: false), requestId), throwsStateError);
    expect(myTxStatus(Wallet(readable: false), [txid]), throwsStateError);
  });

  test('transactions: absent only of a history scanned to the tip', () async {
    final other = Uint8List(32);
    Future<List<TxState>> states(Wallet w) async => [for (final r in await myTxStatus(w, [txid, other])) r.state];
    expect(await states(Wallet(tx: tx(height: 9))), [TxState.mined, TxState.absent]);
    expect(await states(Wallet(tx: tx())), [TxState.waiting, TxState.absent]);
    expect(await states(Wallet(tx: tx(expired: true))), [TxState.expired, TxState.absent]);
    expect(await states(Wallet(tx: tx(height: 9), scanned: false)), [TxState.unread, TxState.unread]);
    expect(await states(Wallet(readable: false, scanned: false)), [TxState.unread, TxState.unread]);
  });
}
