// When the connector polls and which ids each poll reads (CONNECT §5.2),
// counted in GETs. The core is the real one; the directory is a map with
// the rules of CONNECT §3, so an hour of polling runs on the test clock.
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart';
import 'package:zeconnect_wallet/src/mailbox.dart';
import 'package:zeconnect_wallet/testing.dart' show TestApp;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'support.dart' show loadHostLibrary, orchardUa2;

final route = MailboxRoute(
    relay: 'http://127.0.0.1:1', ohttpRelay: 'http://127.0.0.1:2/', keysHash: Uint8List.fromList(List.filled(32, 7)));

/// A directory (§3): a frame stays until its DELETE, a PUT to an id holding
/// other bytes is a 409, every frame is 4096 bytes.
class Directory {
  Directory(this.now);
  final int Function() now;
  final frames = <String, Uint8List>{};

  /// (time, id) of each GET, and the time of each PUT, by the wallet.
  final gets = <(int, String)>[];
  final puts = <int>[];

  /// The ids of [puts], in the order stored.
  final putIds = <String>[];

  /// Seconds added to the clock, by the person or the network.
  int skew = 0;

  /// The wallet's operations fail as a lost connection.
  bool down = false;

  /// The wallet's PUTs alone fail so.
  bool putsFail = false;

  /// GETs of the wallet still answered before the connection is lost.
  int? getsLeft;

  /// Frames stored right after the wallet's first GET of their id.
  final late_ = <String, Uint8List>{};

  /// Answers every GET of the wallet that finds nothing with these bytes.
  Uint8List? forged;

  /// Times of the wallet's polls: GETs of one second are one poll.
  List<int> get polls => {for (final (at, _) in gets) at}.toList();

  Uint8List? take(String id) => frames[id];
  void put(Uint8List id, Uint8List frame) {
    if (frame.length != frameLen) throw MailboxException(400, 'PUT');
    final held = frames[hexOf(id)];
    if (held != null && !listEquals(held, frame)) throw MailboxException(409, 'PUT');
    frames[hexOf(id)] = frame;
  }
}

class Side extends Mailbox {
  Side(this.d, {required this.wallet, http.Client? client}) : super(route, client: client);
  final Directory d;
  final bool wallet;

  void _reach(String what) {
    if (wallet && d.down) throw MailboxException(0, what);
  }

  @override
  Future<void> put(Uint8List id, Uint8List frame) async {
    _reach('PUT');
    if (wallet && d.putsFail) throw MailboxException(0, 'PUT');
    d.put(id, frame);
    if (wallet) {
      d.puts.add(d.now());
      d.putIds.add(hexOf(id));
    }
  }

  @override
  Future<Uint8List?> get(Uint8List id) async {
    final key = hexOf(id);
    if (!wallet) return d.take(key);
    _reach('GET');
    if (d.getsLeft case final n?) {
      if (n == 0) throw MailboxException(0, 'GET');
      d.getsLeft = n - 1;
    }
    d.gets.add((d.now(), key));
    final f = d.take(key);
    if (d.late_.remove(key) case final after?) d.frames[key] = after;
    return f ?? d.forged;
  }

  @override
  Future<void> delete(Uint8List id) async {
    _reach('DELETE');
    d.frames.remove(hexOf(id));
  }
}

class App extends TestApp {
  App(Directory d)
      : _mailbox = Side(d, wallet: false),
        super(route, d.now);
  final Mailbox _mailbox;
  @override
  Mailbox get mailbox => _mailbox;

  Future<Uint8List> ask([int zat = 1000]) => request([PaymentSpec(address: orchardUa2, amountZat: zat, label: null)]);

  /// Seals a request the directory loses; returns where its frame was.
  Outgoing askLost() =>
      session!.requestPayment([const PaymentSpec(address: orchardUa2, amountZat: 999, label: null)], 0).outgoing;
}

void main() {
  setUpAll(loadHostLibrary);

  /// A paired wallet whose run began with its wide poll just now.
  Future<(WalletConnector, App, Directory)> paired(WidgetTester t) async {
    late final Directory d;
    int now() => t.binding.clock.now().millisecondsSinceEpoch ~/ 1000 + d.skew;
    d = Directory(now);
    final w = WalletConnector(
      wallet: const WalletHello(
          walletName: 'Kit Wallet',
          network: Network.test,
          multiRecipient: true,
          nu63: true,
          queries: true,
          maxPayments: 0,
          swaps: false,
          handoffReturn: false),
      store: MemoryWalletStore(),
      mailboxFactory: (_, client) => Side(d, wallet: true, client: client),
      clock: now,
      requestStatus: (_) async => const RequestReport(RequestState.declined),
      txStatus: (ids) async => [for (final _ in ids) TxReport.unread],
    );
    expect(await w.open(), isA<Done<void>>());
    final app = App(d);
    expect(await w.pairFromOfferText(await app.offer()), isA<Done<String>>());
    expect(await app.acceptMsg1(), isTrue);
    expect(await w.poll(), isA<Done<void>>());
    expect(await w.confirm(), isA<Done<HandoffReturn?>>());
    d.gets.clear();
    expect(await w.poll(), isA<Done<void>>());
    expect(d.gets, hasLength(65), reason: 'the first poll reads MAX_SKIP + 1 ids');
    d.gets.clear();
    d.puts.clear();
    addTearDown(() {
      w.dispose();
      app.close();
    });
    return (w, app, d);
  }

  List<int> every(int step, int from, int to) => [for (var s = from; s <= to; s += step) s];

  group('the timer', () {
    testWidgets('polls every 2 s for 120 s after start, then every 5 s', (t) async {
      final (w, _, d) = await paired(t);
      final t0 = d.now();
      w.start();
      await t.pump(const Duration(seconds: 150));
      expect([for (final at in d.polls) at - t0], [...every(2, 2, 120), ...every(5, 125, 150)]);
      w.stop();
      d.gets.clear();
      await t.pump(const Duration(seconds: 60));
      expect(d.gets, isEmpty, reason: 'stopped');
      final t1 = d.now();
      w.start();
      await t.pump(const Duration(seconds: 10));
      expect([for (final at in d.polls) at - t1], every(2, 2, 10), reason: 'resumed');
      w.stop();
    });

    testWidgets('a frame received while idle brings back 2 s for 120 s', (t) async {
      final (w, app, d) = await paired(t);
      w.start();
      await t.pump(const Duration(seconds: 200));
      final last = d.polls.last;
      await app.ask();
      d.gets.clear();
      await t.pump(const Duration(seconds: 150));
      expect(w.requests, hasLength(1));
      final got = last + 5;
      expect([for (final at in d.polls) at - got].takeWhile((s) => s <= 135),
          [0, ...every(2, 2, 120), ...every(5, 125, 135)]);
      w.stop();
    });

    testWidgets('bytes at an id that no frame of the app holds do not bring back 2 s', (t) async {
      final (w, app, d) = await paired(t);
      w.start();
      await t.pump(const Duration(seconds: 200));
      final last = d.polls.last;
      d.gets.clear();
      d.put(app.session!.pollIds(1).current.single, Uint8List(frameLen));
      d.forged = Uint8List(frameLen);
      await t.pump(const Duration(seconds: 30));
      expect([for (final at in d.polls) at - last], every(5, 5, 30));
      w.stop();
    });

    testWidgets('an answer while idle goes out at once, and polls are 2 s apart after it', (t) async {
      final (w, app, d) = await paired(t);
      final id = await app.ask();
      expect(await w.poll(), isA<Done<void>>());
      w.start();
      await t.pump(const Duration(seconds: 201));
      d.gets.clear();
      final t0 = d.now();
      expect(await w.answer(id, const Declined()), isA<Done<void>>());
      expect(d.puts, [t0]);
      expect(d.gets, isEmpty);
      await t.pump(const Duration(seconds: 6));
      expect([for (final at in d.polls) at - t0], [2, 4, 6]);
      w.stop();
    });

    testWidgets('a revoke while idle goes out at once', (t) async {
      final (w, _, d) = await paired(t);
      w.start();
      await t.pump(const Duration(seconds: 201));
      expect(await w.revoke(), isA<Done<void>>());
      expect(d.puts, [d.now()]);
      w.stop();
    });

    testWidgets('a send that failed while idle is tried again every 2 s, however long it takes', (t) async {
      final (w, app, d) = await paired(t);
      final id = await app.ask();
      expect(await w.poll(), isA<Done<void>>());
      w.start();
      await t.pump(const Duration(seconds: 201));
      d.down = true;
      expect(await w.answer(id, const Declined()), isA<Deferred<void>>());
      final t0 = d.now();
      await t.pump(const Duration(seconds: 301));
      expect(d.puts, isEmpty);
      d.down = false;
      await t.pump(const Duration(seconds: 1));
      expect(d.puts, [t0 + 302]);
      w.stop();
    });

    testWidgets('coming to the front while idle reads at once, then every 2 s', (t) async {
      final (w, app, d) = await paired(t);
      w.start();
      await t.pump(const Duration(seconds: 201));
      await app.ask();
      d.gets.clear();
      expect(await w.onForeground(), isA<Done<void>>());
      expect(w.requests, hasLength(1));
      final t0 = d.now();
      await t.pump(const Duration(seconds: 6));
      expect([for (final at in d.polls) at - t0], [0, 2, 4, 6]);
      w.stop();
    });

    testWidgets('coming to the front with nothing waiting polls every 2 s for 120 s too', (t) async {
      final (w, _, d) = await paired(t);
      w.start();
      await t.pump(const Duration(seconds: 201));
      d.gets.clear();
      expect(await w.onForeground(), isA<Done<void>>());
      final t0 = d.now();
      await t.pump(const Duration(seconds: 130));
      expect([for (final at in d.polls) at - t0], [0, ...every(2, 2, 120), 125, 130]);
      w.stop();
    });

    testWidgets('a pairing is polled every 2 s until it ends', (t) async {
      final (w, _, d) = await paired(t);
      expect(await w.revoke(), isA<Done<void>>());
      w.start();
      await t.pump(const Duration(seconds: 201)); // nothing paired, idle
      final app = App(d);
      expect(await w.pairFromOfferText(await app.offer()), isA<Done<String>>());
      d.gets.clear();
      final t0 = d.now();
      await t.pump(const Duration(seconds: 200));
      expect([for (final at in d.polls) at - t0], every(2, 2, 200));
      w.stop();
      app.close();
    });

    for (final epochs in [1, 2]) {
      testWidgets('an hour with nothing happening, $epochs epoch(s) live', (t) async {
        final (w, app, d) = await paired(t);
        if (epochs == 2) {
          await app.startRekey();
          expect(await w.poll(), isA<Done<void>>());
          expect(w.epoch, 1);
        }
        w.start();
        await t.pump(const Duration(minutes: 10));
        d.gets.clear();
        await t.pump(const Duration(hours: 1));
        final perPoll = <int, int>{};
        for (final (at, _) in d.gets) {
          perPoll[at] = (perPoll[at] ?? 0) + 1;
        }
        final sizes = <int, int>{};
        for (final n in perPoll.values) {
          sizes[n] = (sizes[n] ?? 0) + 1;
        }
        expect(sizes, {epochs: 660, 4 * epochs: 58, 65 * epochs: 2});
        expect(d.gets, hasLength(1022 * epochs));
        w.stop();
      });
    }
  });

  group('one poll', () {
    testWidgets('reads one id when nothing waits', (t) async {
      final (w, _, d) = await paired(t);
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(1));
    });

    testWidgets('reads two waiting frames, and the empty id after them', (t) async {
      final (w, app, d) = await paired(t);
      final ids = [await app.ask(1), await app.ask(2)];
      expect(await w.poll(), isA<Done<void>>());
      expect([for (final r in w.requests) r.requestId], ids);
      expect(d.gets, hasLength(3));
      expect(d.frames, isEmpty, reason: 'both deleted');
    });

    testWidgets('60 s after the last, reads four ids and finds a frame past three lost', (t) async {
      final (w, app, d) = await paired(t);
      for (var i = 0; i < 3; i++) {
        app.askLost();
      }
      final id = await app.ask();
      await t.pump(const Duration(seconds: 59));
      expect(await w.poll(), isA<Done<void>>());
      expect(w.requests, isEmpty);
      expect(d.gets, hasLength(1));
      d.gets.clear();
      await t.pump(const Duration(seconds: 1));
      expect(await w.poll(), isA<Done<void>>());
      expect(w.requests.single.requestId, id);
      expect(d.gets, hasLength(4 + 3 + 1), reason: 'the window, the three ids passed over, the next id');
      // The three stay the session's to open; a regular poll leaves them out.
      d.gets.clear();
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(1));
      d.gets.clear();
      await t.pump(const Duration(seconds: 60));
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(4 + 3));
    });

    testWidgets('a clock set back a day makes the wide and the four-id poll due at once', (t) async {
      final (w, _, d) = await paired(t);
      d.skew = -86400;
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(65));
      d.gets.clear();
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(1), reason: 'the new clock counts from the wide poll just made');
      await t.pump(const Duration(seconds: WalletConnector.shortPollEvery));
      d.gets.clear();
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(4));
      // the last wide poll is still behind the clock, the four-id poll ahead of it
      d.skew -= 30;
      d.gets.clear();
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(4));
    });

    testWidgets('a four-id poll that failed is due again at the next', (t) async {
      final (w, app, d) = await paired(t);
      app.askLost();
      final id = await app.ask();
      await t.pump(const Duration(seconds: 60));
      d.getsLeft = 1;
      expect(await w.poll(), isA<Deferred<void>>());
      expect(w.requests, isEmpty);
      d.getsLeft = null;
      expect(await w.poll(), isA<Done<void>>());
      expect(w.requests.single.requestId, id);
    });

    testWidgets('a frame stored just after its id was read is found with the one after it', (t) async {
      final (w, app, d) = await paired(t);
      final first = app.askLost();
      await app.ask();
      d.late_[hexOf(first.id)] = first.frame;
      await t.pump(const Duration(seconds: 60));
      expect(await w.poll(), isA<Done<void>>());
      expect(w.requests, hasLength(2));
      expect(d.frames, isEmpty);
    });

    testWidgets('across a rekey reads on in both epochs, then one id of each', (t) async {
      final (w, app, d) = await paired(t);
      await app.startRekey();
      final id = await app.ask(); // sealed before the app has the accept
      expect(await w.poll(), isA<Done<void>>());
      expect(w.epoch, 1);
      expect(w.requests.single.requestId, id);
      expect(await app.nextEvent(tries: 1), isA<EventRekeyed>());
      d.gets.clear();
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(2));
      final next = await app.ask(); // epoch 1
      expect(await w.poll(), isA<Done<void>>());
      expect(w.requests.last.requestId, next);
    });

    testWidgets('ends when the directory answers every GET with bytes that do not open', (t) async {
      final (w, _, d) = await paired(t);
      d.forged = Uint8List(frameLen);
      expect(await w.poll(), isA<Done<void>>());
      expect(d.gets, hasLength(1));
      d.forged = null;
      expect(w.phase, WalletPhase.paired);
    });

    testWidgets('a query is answered before the next id is read', (t) async {
      final (w, app, d) = await paired(t);
      final id = await app.ask();
      expect(await w.poll(), isA<Done<void>>());
      expect(await w.answer(id, const Declined()), isA<Done<void>>());
      expect(await app.nextEvent(tries: 1), isA<EventPaymentResult>());
      await app.queryRequest(id);
      d.puts.clear();
      d.getsLeft = 1;
      expect(await w.poll(), isA<Deferred<void>>());
      expect(d.puts, hasLength(1));
      expect(await app.nextEvent(tries: 1), isA<EventRequestStatus>());
    });
  });
}
