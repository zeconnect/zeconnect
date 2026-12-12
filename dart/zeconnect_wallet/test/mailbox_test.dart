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
}
