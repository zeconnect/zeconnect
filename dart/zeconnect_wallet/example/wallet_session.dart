import 'package:flutter/widgets.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has: secure storage, its history, its send.
abstract class MyWallet implements SecretStrings, WalletLedger {
  String get networkName; // 'main' or 'test'
  String get accountId;
  Future<SendResult> send(String zip321Uri);
}

ZeconnectSession startZeconnect(MyWallet wallet) {
  tryLoadZeconnectLibrary(log: debugPrint);
  final session = ZeconnectSession(
    hello: () => switch (networkNamed(wallet.networkName)) {
      null => null,
      final network => WalletHello(
          walletName: 'My Wallet',
          network: network,
          multiRecipient: true,
          nu63: true,
          queries: true,
          maxPayments: 0,
          swaps: false,
          handoffReturn: true,
        ),
    },
    secrets: wallet,
    ledger: wallet,
  );
  session.ensureOpen();
  return session;
}

/// Pairing: the person scanned or was handed a `zeconnect1:` offer.
Future<void> pair(ZeconnectSession session, MyWallet wallet, String offer) async {
  await session.pair(offer);
  // The session notifies its listeners as the handshake runs. Once
  // session.connector!.phase is WalletPhase.confirming, show
  // session.connector!.confirmationCode; when the person says it matches
  // the app's:
  await session.confirm(wallet.accountId);
}

/// Each request: show it, then pay or decline.
Future<void> review(ZeconnectSession session, MyWallet wallet, IncomingRequest r, bool approved) async {
  if (!approved) {
    await session.answer(r.requestId, const Declined());
    return;
  }
  await session.payAndAnswer(r.requestId, () => wallet.send(r.uri));
}
