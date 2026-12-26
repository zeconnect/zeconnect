// The README's quick start (example/lib/wallet_session.dart) run as a
// wallet would run it: its review hook refuses a proposal whose outputs
// differ from the request (§6.2 rule 9). No native library.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

// The example is its own package; this runs its file against this one.
// ignore: avoid_relative_lib_imports
import '../example/lib/wallet_session.dart';

class Proposal implements MyProposal {
  Proposal(this.outputs, List<String?>? memos) : memos = memos ?? [for (final _ in outputs) null];
  @override
  final List<(String, BigInt)> outputs;
  @override
  final List<String?> memos;
  @override
  int get feeZat => 10000;
  @override
  int get totalZat => 13000;
}

class Wallet implements MyWallet {
  Wallet(this.reads, {this.memos});
  final List<(String, BigInt)> reads;
  final List<String?>? memos;
  final discarded = <MyProposal>[];

  @override
  String get networkName => 'test';
  @override
  String? get accountId => 'acct-1';
  @override
  Future<MyProposal> propose(String account, String zip321Uri) async => Proposal(reads, memos);
  @override
  Future<SendResult> send(MyProposal p) async => (end: SendEnd.beforeSigning, txid: null, reason: '');
  @override
  Future<void> discard(MyProposal p) async => discarded.add(p);
  @override
  Future<String?> read(String key) async => null;
  @override
  Future<void> write(String key, String value) async {}
  @override
  Future<void> delete(String key) async {}
  @override
  Future<Map<String, HistoryTx>> history(String account) async => {};
  @override
  bool fullyScanned(String account) => true;
  @override
  Future<int> scannedTo(String account) async => 0;
  @override
  Future<int> expiryHeight(String account) async => 40;
  @override
  Future<List<MinedPayment>> paying(String account, List<(String, int)> outputs) async => const [];
}

void main() {
  final request = IncomingRequest(Uint8List(32), 'zcash:?address.0=a&amount.0=0.00001&address.1=b&amount.1=0.00002', const [
    CheckedPayment(address: 'a', amountZat: 1000, label: null, memo: null, message: null),
    CheckedPayment(address: 'b', amountZat: 2000, label: null, memo: null, message: null),
  ]);

  test('a proposal paying exactly the request is offered for review', () async {
    final w = Wallet([('b', BigInt.from(2000)), ('a', BigInt.from(1000))]);
    final p = await MyWalletUi(w).preparePayment(request, 'acct-1');
    expect((p.feeZat, p.totalZat), (10000, 13000));
    expect(w.discarded, isEmpty);
  });

  test('a proposal the wallet read differently is refused and discarded', () async {
    for (final reads in [
      [('a', BigInt.from(1000))],
      [('a', BigInt.from(1000)), ('b', BigInt.from(2001))],
      [('a', BigInt.from(1000)), ('c', BigInt.from(2000))],
      [('a', BigInt.from(1000)), ('b', BigInt.from(2000)), ('b', BigInt.from(2000))],
      <(String, BigInt)>[],
    ]) {
      final w = Wallet(reads);
      await expectLater(MyWalletUi(w).preparePayment(request, 'acct-1'), throwsA(isA<CannotPay>()), reason: '$reads');
      expect(w.discarded, hasLength(1), reason: '$reads');
    }
  });

  test('a proposal with another memo than the review shows is refused and discarded', () async {
    final w = Wallet([('a', BigInt.from(1000)), ('b', BigInt.from(2000))], memos: ['hello', null]);
    await expectLater(MyWalletUi(w).preparePayment(request, 'acct-1'), throwsA(isA<CannotPay>()));
    expect(w.discarded, hasLength(1));
  });
}
