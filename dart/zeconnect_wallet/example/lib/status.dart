import 'dart:typed_data';

import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has, for the two status queries.
abstract class MyStatusWallet {
  /// What you recorded for this request: signing before you signed, and
  /// `recordFor(answer)` with each answer. Null when you decided nothing.
  Future<RequestRecord?> recordOf(Uint8List requestId);

  /// The account's transactions by id, lower-case hex in explorer byte
  /// order; throws when they cannot be read.
  Future<Map<String, HistoryTx>> history();

  /// Scanned to the chain tip, with no block left out.
  Future<bool> fullyScanned();
}

Future<RequestReport> myRequestStatus(MyStatusWallet wallet, Uint8List requestId) async =>
    requestReport(await wallet.recordOf(requestId), wallet.history);

Future<List<TxReport>> myTxStatus(MyStatusWallet wallet, List<Uint8List> txids) async {
  final scanned = await wallet.fullyScanned();
  return txReports(txids, fullyScanned: scanned, history: scanned ? await wallet.history() : const {});
}
