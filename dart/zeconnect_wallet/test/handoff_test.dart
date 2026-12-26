// Same-device handoff checks (CONNECT §2.1) against offers made by the
// real core, and the core's own reader as the oracle for honest input.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart' hide wakeText;
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart' as ffi show wakeText, handoffWakeLink;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'support.dart';

const now = 1800000000;
const hello = WalletHello(
    walletName: 'Kit Wallet',
    network: Network.test,
    multiRecipient: true,
    nu63: true,
    queries: false,
    maxPayments: 0,
    swaps: false,
    handoffReturn: false);
const prefix = 'https://wallet.example/zeconnect/pair';

String offerText(String relay, String appName) {
  final route = MailboxRoute(relay: relay, ohttpRelay: relay, keysHash: Uint8List(32));
  final p = AppPairing.create(route, AppHello(appName: appName, maxZat: 1, returnLink: null), now, 300);
  final text = p.offer().text;
  p.close();
  return text;
}

/// An offer built from §2's layout, for lengths the app side never makes
/// (its AppHello caps the name at 64 bytes; the offer allows 200).
String builtOffer(String relay, String appName) {
  final r = utf8.encode(relay), n = utf8.encode(appName);
  final b = BytesBuilder()
    ..addByte(3) // offer version (§2)
    ..add(List.filled(64, 7))
    ..add((ByteData(8)..setUint64(0, now + 300)).buffer.asUint8List())
    ..addByte(r.length)
    ..add(r)
    ..addByte(r.length)
    ..add(r)
    ..add(List.filled(32, 5))
    ..addByte(n.length)
    ..add(n);
  return offerTextPrefix + base64Url.encode(b.toBytes()).replaceAll('=', '');
}

/// Whether the core reads [text] as an offer.
bool coreReads(String text) {
  try {
    WalletPairing.fromOfferText(text, now, hello).close();
    return true;
  } on ConnectErrorException {
    return false;
  }
}

Matcher refused() => throwsA(isA<HandoffRefused>());

void main() {
  setUpAll(loadHostLibrary);

  group('honest offers pass', () {
    test('the shortest and longest offers the core reads', () {
      final short = offerText('https://a', 'A');
      final made = offerText('https://${'r' * 192}', 'é' * 32);
      final long = builtOffer('https://${'r' * 192}', 'é' * 100);
      // The core's shortest URL is 9 bytes, 8 more than the format bound
      // counts, in each of the two URL fields: 127 offer bytes, 170
      // base64url characters, 181 with the prefix.
      expect(short.length, 181);
      expect(long.length, offerTextMaxLength);
      for (final t in [short, made, long, builtOffer('https://a', 'A')]) {
        expect(coreReads(t), isTrue, reason: t);
        expect(offerFromIntentExtra(t), t);
        expect(offerFromLink('$prefix#$t', prefix), t);
      }
    });

    test('every offer the core reads is accepted here', () {
      final rnd = Random(7);
      var checked = 0;
      for (var i = 0; i < 400; i++) {
        final relay = 'https://${'h' * (1 + rnd.nextInt(192))}';
        // CONNECT §6.2 rule 8 keeps controls (U+007F..=U+009F), U+00AD and
        // U+034F out of a shown name, and one of U+00A0 or U+061C alone is
        // blank; the rest of U+0041..=U+0840 is drawn.
        int shown() {
          for (;;) {
            final c = 0x41 + rnd.nextInt(0x800);
            if (!(c >= 0x7F && c <= 0x9F) && ![0xA0, 0xAD, 0x34F, 0x61C].contains(c)) return c;
          }
        }
        final name = String.fromCharCodes(List.generate(1 + rnd.nextInt(100), (_) => shown()));
        if (utf8.encode(name).length > 200) continue;
        final t = builtOffer(relay, name);
        expect(coreReads(t), isTrue, reason: t);
        expect(checkOfferText(t), t, reason: 'length ${t.length}');
        expect(offerFromLink('$prefix#$t', prefix), t);
        checked++;
      }
      expect(checked, greaterThan(300));
    });

    test('the core refuses an offer whose app name hides or draws nothing', () {
      for (final name in ['A\u034Fpp', 'App\uFE0F', '\u3164', '\u2800', ' ']) {
        expect(coreReads(builtOffer('https://relay.example', name)), isFalse, reason: name.runes.toString());
      }
      for (final name in ['App \u2764\uFE0F', 'A\u00A0pp']) {
        expect(coreReads(builtOffer('https://relay.example', name)), isTrue, reason: name.runes.toString());
      }
    });
  });

  group('intent extra', () {
    late String good;
    setUpAll(() => good = offerText('https://relay.example', 'Example App'));

    test('refuses a missing or non-text extra', () {
      expect(() => offerFromIntentExtra(null), refused());
      expect(() => offerFromIntentExtra(42), refused());
      expect(() => offerFromIntentExtra(good.codeUnits), refused());
    });

    test('refuses another prefix, padding, encoding or extra characters', () {
      final body = good.substring(offerTextPrefix.length);
      for (final bad in [
        '',
        'zeconnect2:$body',
        'ZECONNECT1:$body',
        'zcash:$body',
        'zeconnect1%3A$body',
        '$good=',
        '$good\n',
        ' $good',
        '${good.substring(0, good.length - 1)}+',
        '${good.substring(0, good.length - 1)}/',
        '${good.substring(0, good.length - 1)}é',
      ]) {
        expect(() => offerFromIntentExtra(bad), refused(), reason: bad);
      }
    });

    test('refuses lengths outside the bounds and impossible base64 lengths', () {
      String make(int bodyLength) => offerTextPrefix + 'A' * bodyLength;
      expect(() => checkOfferText(make(168)), refused()); // below the minimum only
      expect(() => checkOfferText(make(169)), refused());
      expect(checkOfferText(make(170)), make(170));
      expect(checkOfferText(make(944)), make(944));
      expect(() => checkOfferText(make(945)), refused());
      expect(() => checkOfferText(make(173)), refused()); // 173 % 4 == 1
      expect(checkOfferText(make(171)), make(171));
      expect(checkOfferText(make(172)), make(172));
    });

    test('a text passing the shape check is still refused by the core', () {
      final fake = offerTextPrefix + 'A' * 200;
      expect(checkOfferText(fake), fake);
      expect(coreReads(fake), isFalse);
    });
  });

  group('universal link', () {
    late String good;
    setUpAll(() => good = offerText('https://relay.example', 'Example App'));

    test('refuses a link that is not exactly the prefix and a fragment', () {
      for (final bad in [
        good,
        prefix,
        '$prefix#',
        '$prefix/#$good',
        '$prefix?x=1#$good',
        '${prefix}x#$good',
        'http://wallet.example/zeconnect/pair#$good',
        'https://WALLET.example/zeconnect/pair#$good',
        'https://wallet.example:443/zeconnect/pair#$good',
        'https://evil.example/zeconnect/pair#$good',
        'https://wallet.example.evil/zeconnect/pair#$good',
        '$prefix#${good.replaceFirst(':', '%3A')}',
        '$prefix#$good#',
        '$prefix#$good?',
      ]) {
        expect(() => offerFromLink(bad, prefix), refused(), reason: bad);
      }
    });

    test('refuses a prefix that is not https, a lower-case host and a path', () {
      for (final bad in [
        'http://wallet.example/pair',
        'https://Wallet.example/pair',
        'https://wallet.example',
        'https://wallet.example/',
        'https://wallet.example/pair/',
        'https://wallet.example//pair',
        'https://wallet.example:8443/pair',
        'https://user@wallet.example/pair',
        'https://wallet.example/pair?x',
        'https://wallet.example/pair#x',
        'https://-wallet.example/pair',
        'https://wallet.example/pa%20ir',
      ]) {
        expect(() => checkLinkPrefix(bad), refused(), reason: bad);
        expect(() => offerFromLink('$bad#$good', bad), refused(), reason: bad);
      }
      for (final ok in [prefix, 'https://link.example.org/zeconnect/pair', 'https://a.b/x']) {
        checkLinkPrefix(ok);
        expect(offerFromLink('$ok#$good', ok), good);
      }
    });
  });

  group('wakes (§2.2)', () {
    const prefix = 'https://wallet.example/zeconnect/pair';
    test('the wake text is the core\'s', () {
      expect(wakeText, ffi.wakeText());
      expect(ffi.handoffWakeLink(prefix), '$prefix#$wakeText');
    });
    test('only the exact text is a wake, in the extra and on the link', () {
      expect(isWakeExtra(wakeText), isTrue);
      expect(isWakeLink('$prefix#$wakeText', prefix), isTrue);
      for (final bad in <Object?>[null, 7, '', 'zeconnect1W', 'zeconnect1w ', ' zeconnect1w', 'zeconnect1wx', 'zeconnect1:']) {
        expect(isWakeExtra(bad), isFalse, reason: '$bad');
      }
      for (final bad in [
        '$prefix#zeconnect1wx',
        '$prefix/#$wakeText',
        '$prefix$wakeText',
        'https://other.example/zeconnect/pair#$wakeText',
        wakeText,
        '',
      ]) {
        expect(isWakeLink(bad, prefix), isFalse, reason: bad);
      }
      // an offer text is not a wake, and a wake is not an offer
      expect(() => offerFromLink('$prefix#$wakeText', prefix), throwsA(isA<HandoffRefused>()));
      expect(() => offerFromIntentExtra(wakeText), throwsA(isA<HandoffRefused>()));
      // a prefix that is not one of §2.1 is refused, as for offers
      expect(() => isWakeLink('http://x/y#$wakeText', 'http://x/y'), throwsA(isA<HandoffRefused>()));
    });
  });
}
