import 'package:flutter/material.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has: secure storage, its history, its send.
abstract class MyWallet implements SecretStrings, WalletLedger {
  String get networkName; // 'main' or 'test'
  String? get accountId;

  /// One unsigned transaction paying the ZIP 321 request as the wallet's own
  /// reader reads it; throws CannotPay when the wallet cannot build it.
  Future<MyProposal> propose(String account, String zip321Uri);
  Future<SendResult> send(MyProposal p);
  Future<void> discard(MyProposal p);
}

abstract class MyProposal {
  int get feeZat;
  int get totalZat;

  /// Each payment output, (address, zatoshi), as the wallet read the URI.
  List<(String, BigInt)> get outputs;

  /// The memo text sent with each of [outputs], in that order; null for none.
  List<String?> get memos;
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
    // §6.2 rules 9 and 13: the wallet's reading must be the payments, and the
    // memos, that the core checked and the review shows.
    final mismatch = outputsMismatch(request.payments, p.outputs, memos: p.memos);
    if (mismatch != null) {
      await wallet.discard(p);
      throw CannotPay(mismatch);
    }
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
          handoffReturn: true,
          lifecycle: true,
        ),
    },
    secrets: wallet,
    ledger: wallet,
  );
  session.ensureOpen();
  return session;
}

/// iOS: your Universal Link prefix, as you publish it to apps, and each
/// Universal Link your app receives. False when it is not a handoff link:
/// route it as before. Android needs nothing.
const myLinkPrefix = 'https://wallet.example/zeconnect/pair';
bool onLink(String link) => ZeconnectHandoff.instance.receiveLink(link, linkPrefix: myLinkPrefix);

/// The wallet's app: each request the paired app sends opens its review,
/// and each offer an app on this phone hands over opens Connect an app.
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
            onPressed: () => ZeconnectRequestSurfacer.openConnect(context),
            child: const Text('Connect an app'),
          ),
        ),
      );
}
