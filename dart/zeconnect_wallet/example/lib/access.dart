import 'dart:typed_data';

import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// What the wallet already has, for the modules it offers.
abstract class MyAccessWallet {
  /// A fresh shielded address of the account: used by no other session.
  Future<String> newShieldedAddress();
  Future<HistoryPage> history(HistoryScope scope);
  Future<CanPay> covers(int zat);
  Future<Uint8List> seed();
}

WalletConnector accessConnector(MyAccessWallet wallet, WalletStore store) => WalletConnector(
      wallet: const WalletHello(
        walletName: 'My Wallet',
        network: Network.main,
        multiRecipient: true,
        nu63: true,
        queries: false,
        maxPayments: 0,
        swaps: false,
        handoffReturn: false,
        access: true,
        viewOnly: true, // also pairs apps that ask for no payments
      ),
      store: store,
      accessModules: AccessModule.address | AccessModule.signIn | AccessModule.appHistory | AccessModule.canPay,
      sessionAddress: wallet.newShieldedAddress, // asked once per session
      history: wallet.history, // throws: answered unread
      canPay: wallet.covers, // past 4 amounts a day: answered limited
    );

/// After a poll: the person decides what waits.
Future<void> decide(WalletConnector c, MyAccessWallet wallet, {required bool Function(int module) approve}) async {
  for (final r in c.accessRequests) {
    var chosen = 0; // none preselected (ACCESS §2.2)
    for (final m in [AccessModule.address, AccessModule.signIn, AccessModule.appHistory, AccessModule.canPay]) {
      if (r.modules & c.accessModules & ~c.grantedModules & m != 0 && approve(m)) chosen |= m;
    }
    await c.grantAccess(r.requestId, chosen);
  }
  for (final s in c.signInRequests) {
    // show s.request.origin
    final ok = approve(AccessModule.signIn);
    await c.answerSignIn(s.queryId, approved: ok, seed: ok ? await wallet.seed() : null);
  }
}
