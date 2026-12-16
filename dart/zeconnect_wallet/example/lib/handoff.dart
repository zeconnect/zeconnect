import 'package:zeconnect_wallet/zeconnect_wallet.dart';

/// Your Universal Link prefix, as you publish it to apps (iOS).
const myLinkPrefix = 'https://wallet.example/zeconnect/pair';

/// Offers and wakes from apps on this phone, and the wakes and returns
/// that go back to them, for [session]. Open your connect screen on each
/// event.
SessionHandoff startHandoff(ZeconnectSession session, void Function(HandoffEvent) openConnect) {
  final handoff = SessionHandoff(session);
  handoff.events.listen(openConnect);
  return handoff;
}

/// iOS: each Universal Link your app receives. False when it is not a
/// handoff link: route it as before.
bool onLink(String link) => ZeconnectHandoff.instance.receiveLink(link, linkPrefix: myLinkPrefix);

/// The connect screen, for a [HandoffOffer]: pair, then on the person's
/// approval confirm, which returns to the app.
Future<void> connect(SessionHandoff handoff, HandoffOffer offer, String account) async {
  await handoff.pair(offer);
  // Once session.connector!.phase is WalletPhase.confirming: when
  // connector.handoff is set, show connector.app!.appName and
  // await handoff.returnTarget() with Approve and Reject; otherwise show
  // connector.confirmationCode. On Approve, or a matching code:
  await handoff.confirm(account);
}
