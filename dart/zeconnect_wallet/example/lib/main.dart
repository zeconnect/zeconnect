import 'package:flutter/material.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'wallet_session.dart';

/// A wallet with no funds and its secrets in memory, so the example builds
/// without a secure-storage package or a chain. A wallet passes its
/// Keychain / Keystore-backed storage and its own history and send.
class _DemoWallet implements MyWallet {
  final _m = <String, String>{};
  @override
  Future<String?> read(String key) async => _m[key];
  @override
  Future<void> write(String key, String value) async => _m[key] = value;
  @override
  Future<void> delete(String key) async => _m.remove(key);
  @override
  Future<Map<String, HistoryTx>> history(String account) async => const {};
  @override
  bool fullyScanned(String account) => false;
  @override
  Future<int> scannedTo(String account) async => 0;
  @override
  Future<int> expiryHeight(String account) async => 40;
  @override
  Future<List<MinedPayment>> paying(String account, List<(String, int)> outputs) async => const [];
  @override
  String get networkName => 'test';
  @override
  String? get accountId => 'demo';
  @override
  Future<MyProposal> propose(String account, String zip321Uri) async =>
      throw const CannotPay('This example wallet holds no funds.');
  @override
  Future<SendResult> send(MyProposal p) => throw UnimplementedError();
  @override
  Future<void> discard(MyProposal p) async {}
}

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final wallet = _DemoWallet();
  runApp(MyApp(session: startZeconnect(wallet), wallet: wallet));
}
