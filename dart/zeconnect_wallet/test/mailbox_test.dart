// Mailbox over Oblivious HTTP (CONNECT §3.1) against the real gateway and
// relay: what it accepts and what it treats as a lost answer.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart';
import 'package:zeconnect_wallet/src/mailbox.dart';
import 'package:zeconnect_wallet/testing.dart' show TestMailbox;

import 'support.dart';

const port = int.fromEnvironment('ZECONNECT_MAILBOX_TEST_PORT', defaultValue: 18791);

void main() {
  late TestMailbox server;
  setUpAll(() async {
    loadHostLibrary();
    server = await startMailbox(port);
  });
  tearDownAll(() => server.kill());

  Matcher lost(String what) =>
      throwsA(isA<MailboxException>().having((e) => e.status, 'status', 0).having((e) => e.what, 'what', contains(what)));

  group('answers are read up to their fixed size', () {
    http.Client streaming(Stream<List<int>> Function() body) =>
        MockClient.streaming((req, _) async => http.StreamedResponse(body(), 200));
    Future<int> read(http.Client c, int cap) async =>
        (await sendCapped(c, http.Request('GET', Uri.parse('http://x.invalid/')), cap)).bodyBytes.length;

    test('a body of exactly the cap is kept, one byte more reads as empty', () async {
      expect(await read(streaming(() => Stream.value(List.filled(maxKeysLen, 1))), maxKeysLen), maxKeysLen);
      expect(await read(streaming(() => Stream.value(List.filled(maxKeysLen + 1, 1))), maxKeysLen), 0);
      expect(
          await read(streaming(() => Stream.fromIterable([List.filled(4000, 1), List.filled(208, 1)])),
              encapsulatedAnswerLen),
          encapsulatedAnswerLen);
      expect(
          await read(streaming(() => Stream.fromIterable([List.filled(4208, 1), [1]])), encapsulatedAnswerLen),
          0);
    });

    test('an endless body stops being read past the cap', () async {
      var sent = 0;
      final endless = streaming(() => Stream.periodic(Duration.zero, (_) {
            sent++;
            return List.filled(1024, 7);
          }));
      expect(await read(endless, maxKeysLen), 0);
      expect(sent, lessThanOrEqualTo(maxKeysLen ~/ 1024 + 2));
    });
  });

  test('put, get, delete through the relay', () async {
    final m = Mailbox(server.route);
    final id = Uint8List(16)..[0] = 1;
    final frame = Uint8List(frameLen)..fillRange(0, frameLen, 7);
    await m.put(id, frame);
    await m.put(id, frame); // 409: the earlier PUT landed
    expect(await m.get(id), frame);
    await m.delete(id);
    expect(await m.get(id), isNull);
    await m.delete(id);
    m.close();
  });

  test('a PUT answered 409 over another sender\'s frame fails, and that frame stays', () async {
    final m = Mailbox(server.route);
    final id = Uint8List(16)..[0] = 2;
    final theirs = Uint8List(frameLen)..fillRange(0, frameLen, 1);
    final mine = Uint8List(frameLen)..fillRange(0, frameLen, 2);
    await m.put(id, theirs);
    await expectLater(
        m.put(id, mine),
        throwsA(isA<MailboxException>()
            .having((e) => e.status, 'status', 409)
            .having((e) => e.what, 'what', contains('another frame'))));
    expect(await m.get(id), theirs);
    await m.put(id, theirs); // the same bytes: an earlier attempt, stored
    m.close();
  });

  test('operations that start together fetch the keys once; a failed fetch is tried again', () async {
    final keys = await http.get(Uri.parse('${server.route.relay}$gatewayPath'));
    var gets = 0, up = false;
    final m = Mailbox(server.route, client: MockClient((req) async {
      if (req.method != 'GET') return http.Response('', 502);
      gets++;
      await Future<void>.delayed(const Duration(milliseconds: 20));
      return up ? http.Response.bytes(keys.bodyBytes, 200) : http.Response('', 502);
    }));
    Future<void> eight(String what) => Future.wait([
          for (var i = 0; i < 8; i++) expectLater(m.get(Uint8List(16)..[0] = i), throwsA(isA<MailboxException>().having((e) => '$e', 'what', contains(what)))),
        ]);
    await eight('keys');
    expect(gets, 1);
    up = true;
    await eight('GET');
    expect(gets, 2);
    await eight('GET');
    expect(gets, 2, reason: 'held once fetched');
  });

  test('keys whose hash is not the offer\'s are never used', () async {
    final h = Uint8List.fromList(server.route.keysHash)..[0] ^= 1;
    final m = Mailbox(MailboxRoute(relay: server.route.relay, ohttpRelay: server.route.ohttpRelay, keysHash: h));
    await expectLater(m.get(Uint8List(16)), lost('do not match'));
    m.close();
  });

  test('an answer that is not an encapsulated response is a lost answer', () async {
    // The keys come from the real gateway; the relay answers are faked.
    final keys = await http.get(Uri.parse('${server.route.relay}$gatewayPath'));
    for (final (status, body) in [
      (200, Uint8List(encResponseLen)), // right size, does not open
      (200, Uint8List(encResponseLen - 1)),
      (400, Uint8List(0)),
      (502, Uint8List(encResponseLen)),
    ]) {
      final client = MockClient((req) async {
        if (req.method == 'GET') return http.Response.bytes(keys.bodyBytes, 200);
        expect(req.headers['Content-Type'], 'message/ohttp-req');
        expect(req.url.toString(), server.route.ohttpRelay);
        return http.Response.bytes(body, status);
      });
      final m = Mailbox(server.route, client: client);
      await expectLater(m.get(Uint8List(16)), lost('GET'), reason: '$status ${body.length}');
      m.close();
    }
    final down = Mailbox(server.route, client: MockClient((_) async => throw http.ClientException('down')));
    await expectLater(down.get(Uint8List(16)), lost('keys'));
  });

  test('ids and frames of the wrong size are refused before sending', () async {
    final m = Mailbox(server.route);
    expect(() => m.get(Uint8List(15)), throwsArgumentError);
    expect(() => m.put(Uint8List(16), Uint8List(frameLen - 1)), throwsArgumentError);
    m.close();
  });

  group('the wallet\'s own relay', () {
    // A relay open to any gateway: POST /{origin} goes to that origin's
    // gateway path. Everything else a client sends reaches the real servers.
    const own = 'https://ohttp.wallet.example';
    late List<String> posts, gets;
    var keyOnly = false; // a relay that is down still answers the key
    http.Client forwarding({bool down = false}) {
      final real = http.Client();
      return MockClient((r) async {
        if (r.method == 'POST') posts.add('${r.url}');
        if (r.method == 'GET') gets.add('${r.url}');
        if (!'${r.url}'.startsWith('$own/')) {
          return http.Response.fromStream(await real.send(http.Request(r.method, r.url)
            ..headers.addAll(r.headers)
            ..bodyBytes = r.bodyBytes));
        }
        if (down && !(keyOnly && r.method == 'GET')) return http.Response('', 502);
        final gateway = '${r.url}'.substring(own.length + 1);
        if (r.method == 'GET') return real.get(Uri.parse('$gateway$gatewayPath'));
        return real.post(Uri.parse('$gateway$gatewayPath'),
            headers: {'content-type': r.headers['content-type']!}, body: r.bodyBytes);
      });
    }

    setUp(() => (posts, gets) = ([], []));

    test('carries every operation and the offer\'s relay none', () async {
      for (final (n, base) in [own, '$own/'].indexed) {
        final m = Mailbox(server.route, client: forwarding(), ohttpRelay: base);
        final id = Uint8List(16)..[0] = 0x70 + n;
        final frame = Uint8List(frameLen)..fillRange(0, frameLen, 3);
        await m.put(id, frame);
        expect(await m.get(id), frame);
        await m.delete(id);
        m.close();
      }
      expect(posts, List.filled(6, '$own/${server.route.relay}'));
      expect(gets, List.filled(2, '$own/${server.route.relay}'), reason: 'the key too, once per client');
    });

    test('that fails is not replaced by the offer\'s relay', () async {
      final m = Mailbox(server.route, client: forwarding(down: true), ohttpRelay: own);
      await expectLater(m.get(Uint8List(16)..[0] = 0x72), lost('GET keys'));
      expect([gets, posts], [['$own/${server.route.relay}'], isEmpty]);
      gets.clear();
      keyOnly = true;
      await expectLater(m.get(Uint8List(16)..[0] = 0x72), lost('GET'));
      expect([gets, posts], [['$own/${server.route.relay}'], ['$own/${server.route.relay}']]);
      m.close();
    });

    test('is absent: the offer\'s relay is used', () async {
      final m = Mailbox(server.route, client: forwarding());
      expect(await m.get(Uint8List(16)..[0] = 0x73), isNull);
      expect([gets, posts], [[server.route.ohttpRelay], [server.route.ohttpRelay]]);
      m.close();
    });

    test('that answers another key is refused, and the directory is not asked', () async {
      final urls = <String>[];
      final m = Mailbox(server.route, client: MockClient((r) async {
        urls.add('${r.url}');
        return http.Response.bytes(Uint8List(1227), 200);
      }));
      await expectLater(m.get(Uint8List(16)), lost('keys do not match the offer'));
      expect(urls, [server.route.ohttpRelay]);
      m.close();
    });

    test('is a URL a request can be appended to', () {
      for (final bad in ['', 'ohttp.example', 'ftp://o.example', 'https://', 'https://u@o.example', 'https://o.example/?a', 'https://o.example/#f', 'https://o.example /']) {
        expect(() => checkOwnRelay(bad), throwsArgumentError, reason: bad);
      }
      expect(checkOwnRelay('https://o.example:8443/base/'), 'https://o.example:8443/base');
    });
  });
}
