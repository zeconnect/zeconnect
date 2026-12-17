/// Same-device handoff (docs/CONNECT.md §2.1): reading an offer that
/// another app passed in an explicit Android intent or an iOS Universal
/// Link. These checks run before the core reads the text, which still
/// decodes and refuses anything malformed or expired.
library;

import 'dart:convert';

/// The intent action an app starts, with the wallet's package set.
const zeconnectPairAction = 'zeconnect.action.PAIR';

/// The `String` extra carrying the offer text.
const zeconnectOfferExtra = 'zeconnect.extra.OFFER';

/// The offer text prefix (§2).
const offerTextPrefix = 'zeconnect1:';

/// Shortest and longest offer text: the prefix and the base64url of a
/// 127..=708-byte offer (§2).
const offerTextMinLength = 181;
const offerTextMaxLength = 955;

/// An offer handed over by another app was refused before the core read
/// it. [reason] is for the wallet's screen and names no part of the input.
class HandoffRefused implements Exception {
  const HandoffRefused(this.reason);
  final String reason;
  @override
  String toString() => 'HandoffRefused: $reason';
}

/// Two offers were handed over while the first was unconfirmed: both are
/// dropped (§2.2). Tell the person that two apps tried to connect at once.
class ConcurrentOffers implements Exception {
  const ConcurrentOffers();
  @override
  String toString() => 'ConcurrentOffers: two apps tried to connect at once';
}

final _base64Url = RegExp(r'^[A-Za-z0-9_-]+$');
final _linkPrefix =
    RegExp(r'^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(/[A-Za-z0-9._~-]+)+$');

/// Returns [text] when it has the shape of an offer text: a `String` of
/// 181..=955 characters, `zeconnect1:` then base64url without padding of a
/// length a base64url text can have. Throws [HandoffRefused] otherwise.
String checkOfferText(Object? text) {
  if (text == null) throw const HandoffRefused('No connect code was received.');
  if (text is! String) throw const HandoffRefused('The connect code is not text.');
  if (text.length < offerTextMinLength || text.length > offerTextMaxLength) {
    throw const HandoffRefused('The connect code has the wrong length.');
  }
  if (!text.startsWith(offerTextPrefix)) {
    throw const HandoffRefused('That is not an app connect code.');
  }
  final body = text.substring(offerTextPrefix.length);
  if (!_base64Url.hasMatch(body) || body.length % 4 == 1) {
    throw const HandoffRefused('The connect code is damaged.');
  }
  return text;
}

/// The offer from the [zeconnectOfferExtra] extra of an intent with the
/// action [zeconnectPairAction]. [extra] is the extra's value as the
/// platform delivered it, `null` when absent.
String offerFromIntentExtra(Object? extra) => checkOfferText(extra);

/// The text of a wake (§2.2), `zeconnect1w`: the app hands the turn back to
/// this wallet with it, in [zeconnectOfferExtra] or as a link's fragment.
/// It carries no value and is not authenticated: on a wake the wallet only
/// reads the mailbox for its pairing in progress
/// ([WalletConnector.onForeground]).
const wakeText = 'zeconnect1w';

/// Whether the [zeconnectOfferExtra] extra is a wake rather than an offer.
bool isWakeExtra(Object? extra) => extra == wakeText;

/// Whether [link] is exactly [prefix], `#` and [wakeText].
bool isWakeLink(String link, String prefix) {
  checkLinkPrefix(prefix);
  return link == '$prefix#$wakeText';
}

/// Throws [HandoffRefused] unless [prefix] is a link prefix of §2.1:
/// `https://`, a lower-case host with no port or userinfo, and a non-empty
/// path of unreserved characters, with no query or fragment.
void checkLinkPrefix(String prefix) {
  if (!_linkPrefix.hasMatch(prefix)) {
    throw const HandoffRefused('This wallet has no valid connect link.');
  }
}

/// The offer from a Universal Link: [link] must be exactly [prefix], `#`,
/// and an offer text. The fragment is taken as delivered, never decoded.
String offerFromLink(String link, String prefix) {
  checkLinkPrefix(prefix);
  if (!link.startsWith('$prefix#')) {
    throw const HandoffRefused('That is not a connect link for this wallet.');
  }
  return checkOfferText(link.substring(prefix.length + 1));
}

/// The expiry of the offer [text] carries (§2), in unix seconds: the u64
/// after the version byte, the psk and the commit. Null when [text] is not
/// an offer text that long, or the value does not fit 63 bits, which the
/// core refuses as too far ahead. An offer is expired once the clock is past
/// it, as the core decides.
int? offerExpiry(String text) {
  if (!text.startsWith(offerTextPrefix)) return null;
  final List<int> bytes;
  try {
    bytes = base64Url.decode(base64Url.normalize(text.substring(offerTextPrefix.length)));
  } on FormatException {
    return null;
  }
  if (bytes.length < 73) return null;
  var expiry = 0;
  for (var i = 65; i < 73; i++) {
    expiry = (expiry << 8) | bytes[i];
  }
  return expiry < 0 ? null : expiry;
}
