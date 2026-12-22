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

  group('a redirect is a lost answer', () {
    late Front relay, directory;
    setUp(() async {
      directory = await Front.start('${server.route.relay}$gatewayPath');
      relay = await Front.start(server.route.ohttpRelay);
    });
    tearDown(() => Future.wait([relay.close(), directory.close()]));
    Mailbox over(http.Client client) => Mailbox(
        MailboxRoute(relay: server.route.relay, ohttpRelay: relay.origin, keysHash: server.route.keysHash),
        client: client);

    for (final (name, client) in [('a plain client', http.Client.new), ('a client that follows by itself', _Follows.new)]) {
      test('$name: neither the key GET nor a POST reaches the directory\'s answer', () async {
        for (final status in [300, 301, 302, 303, 307, 308]) {
          final m = over(client());
          relay.redirect = (_) => (status, '${directory.origin}$gatewayPath');
          await expectLater(m.get(Uint8List(16)), lost('GET keys'), reason: '$status GET');
          // the key is held, then the relay redirects the operation itself
          relay.redirect = null;
          expect(await m.get(Uint8List(16)), isNull);
          relay.redirect = (_) => (status, '${directory.origin}$gatewayPath');
          await expectLater(m.get(Uint8List(16)), lost('GET'), reason: '$status POST');
          // the answer was only lost: the same call works once the relay answers
          relay.redirect = null;
          expect(await m.get(Uint8List(16)), isNull);
          m.close();
        }
        if (name == 'a plain client') expect(directory.seen, isEmpty);
      });
    }

    test('another path of the same relay is no answer either', () async {
      final m = over(_Follows());
      relay.redirect = (q) => q.uri.path == '/' ? (307, '/elsewhere') : (307, '${server.route.ohttpRelay}?x=1');
      await expectLater(m.get(Uint8List(16)), lost('GET keys'));
      m.close();
    });
  });

  group('whatever the wallet\'s client throws is a lost answer', () {
    final thrown = <Object>[
      'http transport: connection reset',
      http.ClientException('reset'),
      const FormatException('tls'),
      42,
    ];
    test('of any type, from send and from the body, for the key and for an operation', () async {
      final keys = await http.get(Uri.parse(server.route.ohttpRelay));
      for (final e in thrown) {
        for (final fromBody in [false, true]) {
          Future<http.StreamedResponse> fail() async =>
              fromBody ? http.StreamedResponse(Stream.error(e), 200) : throw e;
          final key = Mailbox(server.route, client: MockClient.streaming((_, _) => fail()));
          await expectLater(key.get(Uint8List(16)), lost('GET keys'), reason: '$e');
          final op = Mailbox(server.route, client: MockClient.streaming((r, _) => r.method == 'GET'
              ? Future.value(http.StreamedResponse(Stream.value(keys.bodyBytes), 200, headers: keys.headers))
              : fail()));
          await expectLater(op.delete(Uint8List(16)), lost('DELETE'), reason: '$e');
        }
      }
    });

    test('but an Error is a defect and is passed on', () async {
      final m = Mailbox(server.route, client: MockClient((_) async => throw StateError('used after dispose')));
      await expectLater(m.get(Uint8List(16)), throwsStateError);
    });
  });

  test('only a key configuration can be the wrong one; any other answer is lost', () async {
    final keys = await http.get(Uri.parse(server.route.ohttpRelay));
    expect(keys.headers['content-type'], 'application/ohttp-keys');
    const typed = {'content-type': 'application/ohttp-keys'};
    late http.Response answer;
    final m = Mailbox(server.route, client: MockClient((r) async => r.method == 'GET' ? answer : http.Response('', 502)));
    Matcher why(String what) => throwsA(isA<MailboxException>().having((e) => e.what, 'what', what));
    for (final (a, what) in [
      (http.Response('', 502), 'GET keys'),
      (http.Response('', 502, headers: typed), 'GET keys'),
      (http.Response.bytes(keys.bodyBytes, 503, headers: typed), 'GET keys'),
      (http.Response('<html>', 200, headers: {'content-type': 'text/html'}), 'GET keys'),
      (http.Response('', 200), 'GET keys'),
      (http.Response.bytes(Uint8List(1227), 200, headers: typed), 'GET keys do not match the offer'),
      (http.Response.bytes(Uint8List(1227), 200, headers: {'content-type': 'Application/OHTTP-keys; v=1'}), 'GET keys do not match the offer'),
      // the hash decides whether a 200 is used, not its type
      (http.Response.bytes(keys.bodyBytes, 200), 'GET'),
    ]) {
      answer = a;
      await expectLater(m.get(Uint8List(16)), why(what), reason: '${a.statusCode} ${a.headers}');
    }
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
        return http.Response.bytes(Uint8List(1227), 200, headers: {'content-type': 'application/ohttp-keys'});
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

/// A client that follows every redirect itself, method and body kept, as a
/// platform's HTTP stack does for a 307.
class _Follows extends http.BaseClient {
  final _inner = http.Client();

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final r = request as http.Request;
    var url = r.url;
    for (var i = 0; i < 5; i++) {
      final a = await _inner.send(http.Request(r.method, url)
        ..followRedirects = false
        ..headers.addAll(r.headers)
        ..bodyBytes = r.bodyBytes);
      final to = a.headers['location'];
      if (to == null) return a;
      await a.stream.drain<void>();
      url = url.resolve(to);
    }
    throw http.ClientException('too many redirects', url);
  }

  @override
  void close() => _inner.close();
}
