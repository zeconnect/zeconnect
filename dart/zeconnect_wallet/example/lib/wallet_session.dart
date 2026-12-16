import 'package:flutter/material.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has: secure storage, its history, its send.
abstract class MyWallet implements SecretStrings, WalletLedger {
  String get networkName; // 'main' or 'test'
  String? get accountId;

  /// One unsigned transaction paying exactly the ZIP 321 request; throws
  /// CannotPay when the wallet cannot build that transaction.
  Future<MyProposal> propose(String account, String zip321Uri);
  Future<SendResult> send(MyProposal p);
  Future<void> discard(MyProposal p);
}

abstract class MyProposal {
  int get feeZat;
  int get totalZat;
}

/// The screens' hooks into the wallet.
class MyWalletUi extends ZeconnectWalletUi {
  const MyWalletUi(this.wallet);
  final MyWallet wallet;

  @override
  String? get accountId => wallet.accountId;

  @override
  Future<PreparedPayment> preparePayment(IncomingRequest request, String account) async {
    final p = await wallet.propose(account, request.uri);
    return PreparedPayment(
      feeZat: p.feeZat,
      totalZat: p.totalZat,
      send: () => wallet.send(p),
      release: () => wallet.discard(p),
    );
  }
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
          handoffReturn: false,
        ),
    },
    secrets: wallet,
    ledger: wallet,
  );
  session.ensureOpen();
  return session;
}

/// The wallet's app: each request the paired app sends opens its review.
class MyApp extends StatelessWidget {
  MyApp({super.key, required this.session, required this.wallet});
  final ZeconnectSession session;
  final MyWallet wallet;
  final _navigator = GlobalKey<NavigatorState>();

  @override
  Widget build(BuildContext context) => MaterialApp(
        navigatorKey: _navigator,
        builder: (context, child) => ZeconnectRequestSurfacer(
          session: session,
          ui: MyWalletUi(wallet),
          navigatorKey: _navigator,
          child: child!,
        ),
        home: Builder(
          builder: (context) => TextButton(
            // Settings → Connect an app.
            onPressed: () => Navigator.of(context).push(MaterialPageRoute<void>(
              builder: (_) => ZeconnectConnectScreen(session: session, ui: MyWalletUi(wallet)),
            )),
            child: const Text('Connect an app'),
          ),
        ),
      );
}
