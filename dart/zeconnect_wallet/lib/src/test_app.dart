/// The app side of a zeconnect session, for a wallet's own tests.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'ffi/zeconnect_ffi.dart';
import 'mailbox.dart';

/// A local mailbox directory with its Oblivious HTTP gateway, and a
/// development relay in front of it (CONNECT §3.1).
class TestMailbox {
  TestMailbox._(this._mailbox, this._relay, this.route);
  final Process _mailbox;
  final Process _relay;

  /// The route an offer names for this mailbox (`http://` URLs: needs a
  /// dev-relay build of the native library).
  final MailboxRoute route;

  void kill() {
    _relay.kill();
    _mailbox.kill();
  }
}

/// Starts the mailbox directory binary [bin] (`zeconnect-mailbox`, built by
/// `cargo build` in zeconnect's `mailbox/`) on 127.0.0.1:[port] with a key
/// for this run, and `zeconnect-ohttp-relay` from the same directory on
/// [port] + 1; waits until both accept connections. Kill it when done.
Future<TestMailbox> startTestMailbox(String bin, int port) async {
  final mb = await Process.start(bin, ['127.0.0.1:$port']);
  final String line;
  try {
    line = await mb.stdout.transform(const SystemEncoding().decoder).transform(const LineSplitter()).first;
  } catch (_) {
    mb.kill();
    throw StateError('mailbox exited before printing its key hash (is port $port free?)');
  }
  if (!line.startsWith('keys_hash ')) {
    mb.kill();
    throw StateError('mailbox printed $line');
  }
  final hex = line.substring('keys_hash '.length);
  final hash = Uint8List.fromList([for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);
  final relayBin = '${File(bin).parent.path}/zeconnect-ohttp-relay';
  final rl = await Process.start(relayBin, ['127.0.0.1:${port + 1}', 'http://127.0.0.1:$port/.well-known/ohttp-gateway']);
  final route = MailboxRoute(relay: 'http://127.0.0.1:$port', ohttpRelay: 'http://127.0.0.1:${port + 1}/', keysHash: hash);
  try {
    // The mailbox has bound once it prints its hash. The relay is waited
    // for on its socket: under a widget-test binding every HTTP request is
    // answered 400 until the test clears HttpOverrides; sockets are not.
    for (var i = 0; i < 100; i++) {
      try {
        (await Socket.connect('127.0.0.1', port + 1)).destroy();
        return TestMailbox._(mb, rl, route);
      } on SocketException {
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
    }
    throw StateError('relay did not start on ${port + 1}');
  } catch (_) {
    rl.kill();
    mb.kill();
    rethrow;
  }
}

/// Plays the app through the same core and a real mailbox: it makes the
/// offer a wallet scans, completes the handshake, sends requests and
/// queries, and reads the wallet's answers.
class TestApp {
  TestApp(this.route, this.now, {this.hello = const AppHello(appName: 'Test App', maxZat: 2100000000000000, returnLink: null)})
      : mailbox = Mailbox(route);

  /// The mailbox route the offer names (`http://` needs a dev-relay build).
  final MailboxRoute route;

  /// Unix seconds, as the wallet's connector clock.
  final int Function() now;
  final AppHello hello;
  final Mailbox mailbox;
  AppPairing? pairing;
  Session? session;

  /// The confirmation code this side shows (§4.4); not shown when
  /// [handoff] is set.
  String? code;

  /// Set when the pairing is one of §2.2: the wallet's return confirms it.
  bool handoff = false;

  /// What the wallet declared at pairing (§6.1).
  WalletHello? wallet;

  /// PUTs message 0 and returns the offer text for the wallet to scan.
  Future<String> offer({int ttl = 300}) async {
    final p = AppPairing.create(route, hello, now(), ttl);
    final m0 = p.msg0();
    await mailbox.put(m0.id, m0.frame);
    pairing = p;
    return p.offer().text;
  }

  /// Takes message 1 if it is there and PUTs message 2; false when the
  /// wallet has not answered yet.
  Future<bool> acceptMsg1() async {
    final p = pairing!;
    final id = p.offer().msg1Id;
    final f = await mailbox.get(id);
    if (f == null) return false;
    await mailbox.delete(id);
    final paired = p.onMsg1(Fetched(id: id, frame: f), now());
    session = p.session();
    code = paired.confirmationCode;
    handoff = paired.handoff;
    wallet = paired.wallet;
    await mailbox.put(paired.msg2.id, paired.msg2.frame);
    return true;
  }

  /// Whether [url], opened as this app's return link, confirms the pairing
  /// (§2.2, iOS).
  bool confirmReturnLink(String url) => pairing!.confirmHandoffLink(url);

  /// Whether [retText], from the extra `zeconnect.extra.RETURN`, confirms
  /// the pairing (§2.2, Android).
  bool confirmReturnText(String retText) => pairing!.confirmHandoffExtra(retText);

  /// The end time of a request sent to a wallet that declared `lifecycle`:
  /// [seconds] from now; 0 to any other (§6.7).
  int expiresIn(int seconds) => session!.info().wallet.lifecycle ? now() + seconds : 0;

  /// Sends a payment request that expires at [expires], an hour from now when
  /// null; returns its request id.
  Future<Uint8List> request(List<PaymentSpec> payments, {int? expires}) async {
    final sent = session!.requestPayment(payments, expires ?? expiresIn(3600));
    await mailbox.put(sent.outgoing.id, sent.outgoing.frame);
    return sent.requestId;
  }

  /// Sends a swap payment request (SWAP §2), with an `expires` of 0 replaced
  /// by an hour from now when the wallet takes one; returns its request id.
  Future<Uint8List> requestSwap(SwapPaymentSpec payment) async {
    final sent = session!
        .requestSwapPayment(payment.expires == 0 ? payment.copyWith(expires: expiresIn(3600)) : payment);
    await mailbox.put(sent.outgoing.id, sent.outgoing.frame);
    return sent.requestId;
  }

  /// Takes back a request without a result (§6.7).
  Future<void> withdraw(Uint8List requestId) async {
    final out = session!.withdrawRequest(RequestId(requestId: requestId));
    await mailbox.put(out.id, out.frame);
  }

  /// The next event, or null when nothing arrives in [tries] polls 25 ms
  /// apart. A rekey reply is sent. PairingConfirmed is taken and not
  /// returned: `session.info().walletConfirmed` is true from then on.
  Future<Event?> nextEvent({int tries = 40}) async {
    final s = session!;
    for (var i = 0; i < tries; i++) {
      final p = s.pollIds(4);
      for (final id in [...p.previous, ...p.stored, ...p.current]) {
        final f = await mailbox.get(id);
        if (f == null) continue;
        final ev = s.receive(Fetched(id: id, frame: f));
        await mailbox.delete(id);
        if (ev is EventRekeyed && ev.reply != null) {
          await mailbox.put(ev.reply!.id, ev.reply!.frame);
        }
        if (ev is EventPairingConfirmed) continue;
        return ev;
      }
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    return null;
  }

  /// Asks what became of [requestId] (§6.4); returns the query id.
  Future<Uint8List> queryRequest(Uint8List requestId) async {
    final q = session!.queryRequestStatus(RequestId(requestId: requestId));
    await mailbox.put(q.outgoing.id, q.outgoing.frame);
    return q.queryId;
  }

  /// Asks where [txids] (explorer byte order) stand (§6.5); returns the query id.
  Future<Uint8List> queryTxs(List<Uint8List> txids) async {
    final q = session!.queryTxStatus(TxIds(txids: txids));
    await mailbox.put(q.outgoing.id, q.outgoing.frame);
    return q.queryId;
  }

  Future<void> revoke() async {
    final out = session!.revoke();
    await mailbox.put(out.id, out.frame);
  }

  Future<void> startRekey() async {
    final out = session!.startRekey(now());
    await mailbox.put(out.id, out.frame);
  }

  /// The request code this side shows for a request it sent (§6.2.1).
  String requestCode(Uint8List requestId) => session!.requestCode(RequestId(requestId: requestId)).code;

  void close() => mailbox.close();
}
