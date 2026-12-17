// ZeconnectHandoff against a mocked platform channel: what the Android and
// iOS code send and are asked, and what reaches Dart from each.
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/handoff_channel.dart' show handoffChannelName, heldHandoff;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

const prefix = 'https://wallet.example/zeconnect/pair';

/// An offer text of the shortest length §2 allows. Only its shape is read
/// here; the core is not involved.
/// An offer's bytes (§2): version, psk, commit, then the expiry as a u64.
String offerUntil(int expiry, {int fill = 0}) {
  final b = List<int>.filled(127, fill)..[0] = 1;
  for (var i = 0; i < 8; i++) {
    b[65 + i] = (expiry >> (56 - 8 * i)) & 0xff;
  }
  return '$offerTextPrefix${base64Url.encode(b).replaceAll('=', '')}';
}

/// Never past its expiry while these run.
final offer = offerUntil(0x7fffffffffffffff);
final retText = 'zeconnect1r:${'B' * 43}';
const returnLink = 'https://app.example/zeconnect/return';

const channel = MethodChannel(handoffChannelName);

TestDefaultBinaryMessenger get messenger => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

/// Every call Dart made on the channel, and what the platform answers.
class Platform {
  final calls = <MethodCall>[];
  Object? Function(MethodCall call) answer = (_) => null;

  void install() => messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return answer(call);
      });

  List<String> get methods => [for (final c in calls) c.method];
}

/// The Android side calling Dart, as ZeconnectWalletPlugin.kt does.
Future<ByteData?> native(String method, [Object? args]) {
  return messenger.handlePlatformMessage(
      handoffChannelName, const StandardMethodCodec().encodeMethodCall(MethodCall(method, args)), (_) {});
}

Future<void> settle() async {
  for (var i = 0; i < 5; i++) {
    await Future<void>.delayed(Duration.zero);
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late Platform platform;

  setUp(() {
    platform = Platform()..install();
  });
  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    debugDefaultTargetPlatformOverride = null;
  });

  group('Android intake', () {
    setUp(() => debugDefaultTargetPlatformOverride = TargetPlatform.android);

    test('ready is sent once, at the first listen, and not before', () async {
      final h = ZeconnectHandoff(channel: channel);
      await settle();
      expect(platform.calls, isEmpty);
      final a = h.events.listen((_) {});
      await settle();
      final b = h.events.listen((_) {});
      await a.cancel();
      h.events.listen((_) {});
      await settle();
      expect(platform.methods, ['ready']);
      await b.cancel();
    });

    test('an offer, with and without the launching package; a wake; refusals', () async {
      final h = ZeconnectHandoff(channel: channel);
      final got = <HandoffEvent>[];
      h.events.listen(got.add);
      await settle();
      await native('onPair', {'extra': offer, 'from': 'org.example.app'});
      await native('onPair', {'extra': offer, 'from': null});
      await native('onPair', {'extra': offer, 'from': ''});
      await native('onPair', {'extra': wakeText, 'from': 'org.example.app'});
      await native('onPair', {'extra': null, 'from': 'org.example.app'});
      await native('onPair', {'extra': offer.replaceRange(20, 21, '+'), 'from': null});
      await native('onPair', {'extra': 'zeconnect1w ', 'from': null});
      await native('onPair', null);
      await settle();
      expect(got.length, 8);
      final o = got[0] as HandoffOffer;
      expect((o.text, o.launchedFrom), (offer, 'org.example.app'));
      expect((got[1] as HandoffOffer).launchedFrom, isNull);
      expect((got[2] as HandoffOffer).launchedFrom, isNull, reason: 'an empty package is no package');
      expect(got[3], isA<WakeReceived>());
      expect((got[4] as HandoffRefusal).reason, 'No connect code was received.');
      expect((got[5] as HandoffRefusal).reason, 'The connect code is damaged.');
      expect(got[6], isA<HandoffRefusal>(), reason: 'only the exact wake text is a wake');
      expect(got[7], isA<HandoffRefusal>());
    });

    test('a method the package does not define is not implemented', () async {
      final h = ZeconnectHandoff(channel: channel);
      final got = <HandoffEvent>[];
      h.events.listen(got.add);
      await settle();
      final reply = await native('onWhatever', {'extra': offer});
      expect(reply, isNull, reason: 'a null reply is notImplemented');
      await settle();
      expect(got, isEmpty);
    });

    test('while nobody listens one event is held, once, for the next listener', () async {
      final h = ZeconnectHandoff(channel: channel);
      final first = <HandoffEvent>[];
      final sub = h.events.listen(first.add);
      await settle();
      await sub.cancel();
      await native('onPair', {'extra': 42, 'from': 'org.old.app'});
      await native('onPair', {'extra': offer, 'from': 'org.new.app'});
      await settle();
      expect(first, isEmpty);
      final second = <HandoffEvent>[];
      final third = <HandoffEvent>[];
      final sub2 = h.events.listen(second.add);
      await settle();
      await sub2.cancel();
      h.events.listen(third.add);
      await settle();
      expect([for (final e in second) (e as HandoffOffer).launchedFrom], ['org.new.app']);
      expect(third, isEmpty, reason: 'a held event is delivered once');
    });

    test('two offers while nobody listens are held as one refusal of both (§2.2)', () async {
      for (final between in <Object?>[null, 'zeconnect1w', 42]) {
        final h = ZeconnectHandoff(channel: channel);
        final sub = h.events.listen((_) {});
        await settle();
        await sub.cancel();
        await native('onPair', {'extra': offer, 'from': 'org.one.app'});
        if (between != null) await native('onPair', {'extra': between, 'from': 'org.other.app'});
        await native('onPair', {'extra': offer, 'from': 'org.two.app'});
        await native('onPair', {'extra': offer, 'from': 'org.three.app'});
        final got = <HandoffEvent>[];
        h.events.listen(got.add);
        await settle();
        expect(got, hasLength(1), reason: 'between: $between');
        expect((got.single as HandoffRefusal).cause, isA<ConcurrentOffers>());
        expect(identical(got.single, concurrentOffersRefusal), isTrue);
      }
    });

    test('the same offer handed over twice from one package is held once; a changed text or package is a second offer', () async {
      final other = '$offerTextPrefix${'B' * 170}';
      for (final (second, from2, one) in <(String, String?, bool)>[
        (offer, 'org.one.app', true), // the same offer again, e.g. a second tap
        (other, 'org.one.app', false), // another offer from that app
        (offer, 'org.two.app', false), // the same text from another app
        (offer, null, false), // the same text with no launching package
      ]) {
        final h = ZeconnectHandoff(channel: channel);
        final sub = h.events.listen((_) {});
        await settle();
        await sub.cancel();
        await native('onPair', {'extra': offer, 'from': 'org.one.app'});
        await native('onPair', {'extra': second, 'from': from2});
        final got = <HandoffEvent>[];
        h.events.listen(got.add);
        await settle();
        expect(got, hasLength(1), reason: '$from2');
        if (one) {
          expect((got.single as HandoffOffer).launchedFrom, 'org.one.app');
          expect((got.single as HandoffOffer).text, offer);
        } else {
          expect(identical(got.single, concurrentOffersRefusal), isTrue, reason: '$from2 ${second == offer}');
        }
      }
      // with no launching package either time (iOS, or an Android app that shares none)
      expect(heldHandoff(HandoffOffer(offer), HandoffOffer(offer), now: 0), isA<HandoffOffer>());
      // once refused, the same offer again stays refused
      expect(heldHandoff(concurrentOffersRefusal, HandoffOffer(offer), now: 0), same(concurrentOffersRefusal));
    });

    test('a held offer past its expiry is replaced; one not yet past is kept', () {
      final fresh = HandoffOffer(offerUntil(2000, fill: 7));
      expect(offerExpiry(offerUntil(1000)), 1000);
      expect(offerExpiry(offerUntil(0x7fffffffffffffff)), 0x7fffffffffffffff);
      expect(offerExpiry('${offerTextPrefix}AAAA'), isNull, reason: 'too short to carry one');
      // past it: the new offer takes its place, and a wake or refusal ends it too
      expect(identical(heldHandoff(HandoffOffer(offerUntil(1000)), fresh, now: 1001), fresh), isTrue);
      const wake = WakeReceived();
      expect(identical(heldHandoff(HandoffOffer(offerUntil(1000)), wake, now: 1001), wake), isTrue);
      // at its expiry it is still live, as the core decides (now > expiry)
      expect(heldHandoff(HandoffOffer(offerUntil(1000)), fresh, now: 1000), same(concurrentOffersRefusal));
      expect(heldHandoff(HandoffOffer(offerUntil(1000)), wake, now: 999), isA<HandoffOffer>());
      // an expiry the text does not carry leaves the old rule
      final short = HandoffOffer('${offerTextPrefix}AAAA');
      expect(heldHandoff(short, fresh, now: 1 << 40), same(concurrentOffersRefusal));
    });

    test('an offer held while nobody listens is not replaced by a wake or a refused handoff', () async {
      for (final later in <Object?>['zeconnect1w', 42, null, 'zeconnect1:AA']) {
        final h = ZeconnectHandoff(channel: channel);
        final sub = h.events.listen((_) {});
        await settle();
        await sub.cancel();
        await native('onPair', {'extra': offer, 'from': 'org.one.app'});
        await native('onPair', {'extra': later, 'from': 'org.other.app'});
        final got = <HandoffEvent>[];
        h.events.listen(got.add);
        await settle();
        expect([for (final e in got) (e as HandoffOffer).launchedFrom], ['org.one.app'], reason: 'later: $later');
      }
    });

    test('the Android side holding two offers hands over one refusal of both', () async {
      final h = ZeconnectHandoff(channel: channel);
      final got = <HandoffEvent>[];
      h.events.listen(got.add);
      await settle();
      await native('onPair', {'extra': null, 'from': null, 'concurrent': 'true'});
      await native('onPair', {'extra': offer, 'from': 'org.example.app', 'concurrent': null});
      await settle();
      expect(got, hasLength(2));
      expect((got[0] as HandoffRefusal).cause, isA<ConcurrentOffers>());
      expect((got[1] as HandoffOffer).launchedFrom, 'org.example.app');
    });

    test('offers to a listener arrive one by one; the connector refuses the second', () async {
      final h = ZeconnectHandoff(channel: channel);
      final got = <HandoffEvent>[];
      h.events.listen(got.add);
      await settle();
      await native('onPair', {'extra': offer, 'from': 'org.one.app'});
      await native('onPair', {'extra': offer, 'from': 'org.two.app'});
      await settle();
      expect([for (final e in got) (e as HandoffOffer).launchedFrom], ['org.one.app', 'org.two.app']);
    });

    test('the return and the wake go to the launching package as RETURN', () async {
      final h = ZeconnectHandoff(channel: channel);
      platform.answer = (c) => (c.arguments as Map)['package'] == 'org.example.app';
      final r = HandoffReturn(link: '$returnLink#$retText', retText: retText);
      expect(await h.deliverReturn(r, toPackage: 'org.example.app'), isTrue);
      expect(await h.deliverWake(const HandoffWake('$returnLink#zeconnect1w'), toPackage: 'org.example.app'), isTrue);
      expect(await h.deliverReturn(r, toPackage: 'org.absent.app'), isFalse);
      expect([for (final c in platform.calls) c.arguments], [
        {'package': 'org.example.app', 'text': retText},
        {'package': 'org.example.app', 'text': wakeText},
        {'package': 'org.absent.app', 'text': retText},
      ]);
      expect(platform.methods.toSet(), {'returnTo'});

      platform.calls.clear();
      expect(await h.deliverReturn(r), isFalse, reason: 'no launching package');
      expect(await h.deliverReturn(r, toPackage: ''), isFalse);
      for (final bad in ['', '$retText\n', 'zeconnect1r:${'B' * 42}', offer, 'zeconnect1w ']) {
        expect(await h.deliverReturn(HandoffReturn(link: '$returnLink#$bad', retText: bad), toPackage: 'org.example.app'),
            isFalse,
            reason: 'not a return text: $bad');
      }
      expect(platform.calls, isEmpty);

      platform.answer = (_) => throw PlatformException(code: 'bad_args');
      expect(await h.deliverReturn(r, toPackage: 'org.example.app'), isFalse);
    });

    test('the launching package is named by its label, when one can be read', () async {
      final h = ZeconnectHandoff(channel: channel);
      platform.answer = (c) => switch ((c.arguments as Map)['package']) {
            'org.example.app' => 'Example App',
            'org.empty.app' => '',
            _ => null,
          };
      expect(await h.appLabel('org.example.app'), 'Example App');
      expect(await h.appLabel('org.empty.app'), isNull);
      expect(await h.appLabel('org.absent.app'), isNull);
      expect(platform.methods, ['appLabel', 'appLabel', 'appLabel']);
    });
  });

  group('iOS links', () {
    setUp(() => debugDefaultTargetPlatformOverride = TargetPlatform.iOS);

    test('an offer, a wake, and refusals; other links are not taken', () async {
      final h = ZeconnectHandoff(channel: channel);
      final got = <HandoffEvent>[];
      h.events.listen(got.add);
      await settle();
      expect(platform.calls, isEmpty, reason: 'iOS has no intent to hold: no ready');

      expect(h.receiveLink('$prefix#$offer', linkPrefix: prefix), isTrue);
      expect(h.receiveLink('$prefix#$wakeText', linkPrefix: prefix), isTrue);
      expect(h.receiveLink(prefix, linkPrefix: prefix), isTrue);
      expect(h.receiveLink('$prefix#', linkPrefix: prefix), isTrue);
      expect(h.receiveLink('$prefix#${offer.replaceFirst(':', '%3A')}', linkPrefix: prefix), isTrue);
      await settle();
      expect((got[0] as HandoffOffer).text, offer);
      expect((got[0] as HandoffOffer).launchedFrom, isNull);
      expect(got[1], isA<WakeReceived>());
      expect([for (final e in got.skip(2)) e.runtimeType], [HandoffRefusal, HandoffRefusal, HandoffRefusal]);

      got.clear();
      for (final other in [
        'https://wallet.example/send?to=x',
        '$prefix/more#$offer',
        '$prefix?x=1#$offer',
        'https://other.example/zeconnect/pair#$offer',
        'http://wallet.example/zeconnect/pair#$offer',
        'https://wallet.example/zeconnect/pai',
      ]) {
        expect(h.receiveLink(other, linkPrefix: prefix), isFalse, reason: other);
      }
      await settle();
      expect(got, isEmpty);
    });

    test('a prefix that is not one of §2.1 is a programming error', () {
      final h = ZeconnectHandoff(channel: channel);
      for (final bad in ['http://wallet.example/p', 'https://Wallet.example/p', 'https://wallet.example', '$prefix/']) {
        expect(() => h.receiveLink('$bad#$offer', linkPrefix: bad), throwsArgumentError, reason: bad);
      }
      expect(h.receiveLink('$prefix#$offer', linkPrefix: prefix), isTrue);
    });

    test('the return and the wake open the return link as a Universal Link only', () async {
      final h = ZeconnectHandoff(channel: channel);
      platform.answer = (_) => true;
      final r = HandoffReturn(link: '$returnLink#$retText', retText: retText);
      expect(await h.deliverReturn(r), isTrue);
      expect(await h.deliverWake(const HandoffWake('$returnLink#zeconnect1w')), isTrue);
      expect(platform.methods, ['openUniversalLink', 'openUniversalLink']);
      expect([for (final c in platform.calls) c.arguments], [
        {'url': '$returnLink#$retText'},
        {'url': '$returnLink#zeconnect1w'},
      ]);

      platform.answer = (_) => false;
      expect(await h.deliverReturn(r), isFalse, reason: 'iOS opened no app');

      platform.calls.clear();
      for (final link in [
        'http://app.example/zeconnect/return#$retText',
        'https://user@app.example/zeconnect/return#$retText',
        '$returnLink#zeconnect1w',
        returnLink,
        'https:///zeconnect/return#$retText',
        '$returnLink#$retText#',
      ]) {
        expect(await h.deliverReturn(HandoffReturn(link: link, retText: retText)), isFalse, reason: link);
      }
      expect(platform.calls, isEmpty);
    });

    test('there is no launching package to label', () async {
      expect(await ZeconnectHandoff(channel: channel).appLabel('org.example.app'), isNull);
      expect(platform.calls, isEmpty);
    });
  });

  test('elsewhere nothing is delivered and nothing is asked', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
    final h = ZeconnectHandoff(channel: channel);
    h.events.listen((_) {});
    await settle();
    final r = HandoffReturn(link: '$returnLink#$retText', retText: retText);
    expect(await h.deliverReturn(r, toPackage: 'org.example.app'), isFalse);
    expect(await h.appLabel('org.example.app'), isNull);
    expect(platform.calls, isEmpty);
  });
}
