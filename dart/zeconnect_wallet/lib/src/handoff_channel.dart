/// Same-device handoff through the platform (docs/CONNECT.md §2.1, §2.2):
/// the offers and wakes other apps on this phone hand the wallet, and the
/// wakes and returns the wallet hands back.
///
/// Android: this package's manifest declares the exported activity for
/// [zeconnectPairAction]; it passes only the [zeconnectOfferExtra] String
/// and the launching package to Dart, and brings the wallet's own task to
/// the front. iOS: the wallet passes each Universal Link it receives to
/// [ZeconnectHandoff.receiveLink].
library;

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart' show AppLifecycleListener;

import 'connector.dart' show Done, HandoffWake, Outcome, Refused, WalletPhase;
import 'ffi/zeconnect_ffi.dart' show HandoffReturn;
import 'handoff.dart';
import 'session.dart';

/// The method channel between [ZeconnectHandoff] and this package's
/// Android and iOS code.
@visibleForTesting
const handoffChannelName = 'zeconnect_wallet/handoff';

/// Something another app on this phone handed the wallet.
sealed class HandoffEvent {
  const HandoffEvent();
}

/// An offer handed over (§2.1). Pair with it by
/// [SessionHandoff.pair], or `session.pair(text, handedOver: true,
/// returnPackage: launchedFrom)`.
final class HandoffOffer extends HandoffEvent {
  const HandoffOffer(this.text, {this.launchedFrom});

  /// The offer text, checked with [checkOfferText].
  final String text;

  /// Android: the package that started the PAIR intent, when that app
  /// shared its identity (`Activity.getLaunchedFromPackage()`, Android 14
  /// and later; §2.2). The wallet returns to it. Null otherwise, and always
  /// on iOS, where the return goes to the app's return link.
  final String? launchedFrom;

  @override
  String toString() => 'HandoffOffer(launchedFrom: $launchedFrom)';
}

/// A wake (§2.2): the app stored its handshake frame and hands the wallet
/// its turn. It carries nothing and anyone can send one.
final class WakeReceived extends HandoffEvent {
  const WakeReceived();
}

/// A handoff that carried no valid offer, or a wake that could not be
/// delivered. [reason] is for the wallet's screen and names no part of the
/// input.
final class HandoffRefusal extends HandoffEvent {
  const HandoffRefusal(this.reason, [this.cause]);
  final String reason;

  /// [HandoffUndelivered] for a wake no app took; null for a refused offer.
  final Object? cause;

  @override
  String toString() => 'HandoffRefusal($reason)';
}

/// Two offers of §2.1 arrived before the first was read: both are refused,
/// with a handed-over pairing in progress (§2.2). Its cause is
/// [ConcurrentOffers].
const concurrentOffersRefusal = HandoffRefusal('Two apps tried to connect at once.', ConcurrentOffers());

/// Whether [e] is [concurrentOffersRefusal] or another refusal for the same
/// reason.
bool _concurrent(HandoffEvent e) => e is HandoffRefusal && e.cause is ConcurrentOffers;

/// What waits to be read once [next] arrives while [held] waits (CONNECT
/// §2.2): a second offer while an offer waits makes both
/// [concurrentOffersRefusal]; the same offer again, with the same text from
/// the same launching package, is that one offer handed over twice and
/// leaves it waiting; a wake or a refused handoff, neither of which is an
/// offer, does not replace a waiting offer or that refusal; anything else is
/// replaced by [next]. A waiting offer whose expiry is before [now], unix
/// seconds, has ended its pairing (§2.2), and [next] replaces it.
HandoffEvent heldHandoff(HandoffEvent held, HandoffEvent next, {required int now}) {
  if (held is HandoffOffer) {
    final expiry = offerExpiry(held.text);
    if (expiry != null && now > expiry) return next;
  }
  final offerWaits = held is HandoffOffer || _concurrent(held);
  if (!offerWaits) return next;
  if (held is HandoffOffer &&
      next is HandoffOffer &&
      held.text == next.text &&
      held.launchedFrom == next.launchedFrom) {
    return held;
  }
  if (next is HandoffOffer || _concurrent(next)) return concurrentOffersRefusal;
  return held;
}

/// The app a wake or return was meant for could not be reached: iOS opened
/// no app for its return link, or on Android no activity of the launching
/// package takes `zeconnect.action.RETURN`. The pairing is dropped (§2.2).
class HandoffUndelivered implements Exception {
  const HandoffUndelivered();
  String get reason => 'The app could not be reached. Try connecting again from the app.';
  @override
  String toString() => 'HandoffUndelivered: $reason';
}

/// The return text of §2.2: `zeconnect1r:` and the base64url of 32 bytes.
final _returnText = RegExp(r'^zeconnect1r:[A-Za-z0-9_-]{43}$');

/// Whether [text] may be handed back to an app: a return text or the wake.
bool _deliverable(String text) => text == wakeText || _returnText.hasMatch(text);

/// A stream that holds one event while nobody listens and gives it to the
/// next listener: an offer is a one-time pairing secret, so only one is
/// ever held, in memory only. What is held is [heldHandoff] of the held
/// event and the next.
class _Latest {
  _Latest({void Function()? onFirstListen}) : _onFirstListen = onFirstListen {
    _c = StreamController<HandoffEvent>.broadcast(onListen: _onListen);
  }

  late final StreamController<HandoffEvent> _c;
  final void Function()? _onFirstListen;
  HandoffEvent? _held;
  bool _listened = false;

  Stream<HandoffEvent> get stream => _c.stream;

  void add(HandoffEvent e) {
    if (_c.hasListener) {
      _c.add(e);
    } else {
      final h = _held;
      _held = h == null ? e : heldHandoff(h, e, now: DateTime.now().millisecondsSinceEpoch ~/ 1000);
    }
  }

  void _onListen() {
    final h = _held;
    _held = null;
    if (h != null) _c.add(h);
    if (!_listened) {
      _listened = true;
      _onFirstListen?.call();
    }
  }

  Future<void> close() => _c.close();
}

/// The platform side of same-device handoff. Use [instance].
class ZeconnectHandoff {
  /// [channel] is for tests.
  ZeconnectHandoff({@visibleForTesting MethodChannel? channel})
      : _channel = channel ?? const MethodChannel(handoffChannelName) {
    _events = _Latest(onFirstListen: _ready);
  }

  static final ZeconnectHandoff instance = ZeconnectHandoff();

  final MethodChannel _channel;
  late final _Latest _events;

  static bool get _android => !kIsWeb && defaultTargetPlatform == TargetPlatform.android;
  static bool get _ios => !kIsWeb && defaultTargetPlatform == TargetPlatform.iOS;

  /// Every offer, wake and refusal, in order of arrival. The Android side
  /// holds an intent until this stream is first listened to; while nobody
  /// listens, one event is held for the next listener ([heldHandoff]): two
  /// offers before either is read are held as [concurrentOffersRefusal].
  Stream<HandoffEvent> get events => _events.stream;

  Future<void> _ready() async {
    if (!_android) return;
    _channel.setMethodCallHandler(_onCall);
    try {
      await _channel.invokeMethod<void>('ready');
    } on MissingPluginException {
      // An engine without this package's plugin never delivers an intent.
    }
  }

  Future<Object?> _onCall(MethodCall call) async {
    if (call.method != 'onPair') {
      throw MissingPluginException('Unknown method ${call.method}');
    }
    final args = call.arguments;
    // The Android side held two offers before this side was ready.
    if (args is Map && args['concurrent'] == 'true') {
      _events.add(concurrentOffersRefusal);
      return null;
    }
    final extra = args is Map ? args['extra'] : null;
    final from = args is Map ? args['from'] : null;
    receiveExtra(extra, launchedFrom: from is String && from.isNotEmpty ? from : null);
    return null;
  }

  /// The [zeconnectOfferExtra] extra of a PAIR intent as the platform
  /// delivered it (null when absent), and the package that started the
  /// intent. This package's Android side calls it; a wallet that receives
  /// the intent in its own code may too.
  void receiveExtra(Object? extra, {String? launchedFrom}) {
    if (isWakeExtra(extra)) {
      _events.add(const WakeReceived());
      return;
    }
    _events.add(_read(() => HandoffOffer(offerFromIntentExtra(extra), launchedFrom: launchedFrom)));
  }

  /// A Universal Link the wallet received. True when it is a handoff link,
  /// exactly [linkPrefix] or [linkPrefix] then `#`: it is then an event on
  /// [events] (a refusal unless the fragment is exactly an offer text or
  /// the wake). False for any other link, which the wallet routes as
  /// before. Throws [ArgumentError] when [linkPrefix] is not a link prefix
  /// of §2.1.
  bool receiveLink(String url, {required String linkPrefix}) {
    try {
      checkLinkPrefix(linkPrefix);
    } on HandoffRefused {
      throw ArgumentError.value(linkPrefix, 'linkPrefix', 'not a link prefix of CONNECT §2.1');
    }
    if (url != linkPrefix && !url.startsWith('$linkPrefix#')) return false;
    if (isWakeLink(url, linkPrefix)) {
      _events.add(const WakeReceived());
    } else {
      _events.add(_read(() => HandoffOffer(offerFromLink(url, linkPrefix))));
    }
    return true;
  }

  HandoffEvent _read(HandoffOffer Function() read) {
    try {
      return read();
    } on HandoffRefused catch (e) {
      return HandoffRefusal(e.reason);
    }
  }

  /// Hands [ret] back to the app after the person approved (§2.2): on iOS
  /// opens [HandoffReturn.link] as a Universal Link only; on Android sends
  /// [HandoffReturn.retText] to [toPackage], the offer's
  /// [HandoffOffer.launchedFrom]. True when an app took it.
  Future<bool> deliverReturn(HandoffReturn ret, {String? toPackage}) =>
      _deliver(ret.link, ret.retText, toPackage);

  /// Hands the app its turn (§2.2), as [deliverReturn] does.
  Future<bool> deliverWake(HandoffWake wake, {String? toPackage}) =>
      _deliver(wake.link, wake.text, toPackage);

  Future<bool> _deliver(String link, String text, String? toPackage) async {
    if (!_deliverable(text)) return false;
    try {
      if (_ios) {
        // Only an https link whose fragment is the text: the fragment
        // never reaches a server, and iOS opens it in no browser.
        final uri = Uri.tryParse(link);
        if (uri == null ||
            uri.scheme != 'https' ||
            uri.host.isEmpty ||
            uri.userInfo.isNotEmpty ||
            !link.endsWith('#$text') ||
            uri.fragment != text) {
          return false;
        }
        return await _channel.invokeMethod<bool>('openUniversalLink', {'url': link}) ?? false;
      }
      if (_android) {
        if (toPackage == null || toPackage.isEmpty) return false;
        return await _channel.invokeMethod<bool>('returnTo', {'package': toPackage, 'text': text}) ?? false;
      }
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
    return false;
  }

  /// Android: [package]'s label on this device, for the approval screen
  /// (§2.2). Null when it cannot be read, and on other platforms.
  Future<String?> appLabel(String package) async {
    if (!_android) return null;
    try {
      final l = await _channel.invokeMethod<Object?>('appLabel', {'package': package});
      return l is String && l.isNotEmpty ? l : null;
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }
}

/// The Android approval's name for launching package [pkg] (CONNECT §2.2,
/// "the label and package"): "Label (package)", or the package alone when
/// [label] is absent, blank or the package itself. Any app writes its own
/// label, so the only brackets are the package's: each bracket in the label
/// reads as a space. So do characters drawn as nothing or as white space, a
/// run of them as one space; formatting characters (direction marks and
/// overrides, zero-width characters) are dropped. The label can then neither
/// show another package in the place of [pkg] nor move or hide it.
String launcherName(String? label, String pkg) {
  final l = (label ?? '')
      .replaceAll(_blank, ' ')
      .replaceAll(_formatting, '')
      .replaceAll(_brackets, ' ')
      .replaceAll(RegExp(r'\s+'), ' ')
      .trim();
  return !_drawn.hasMatch(l) || l == pkg ? pkg : '$l ($pkg)';
}

/// Control and private-use characters, the Hangul fillers, the empty Braille
/// cell and the null notehead.
final _blank =
    RegExp(r'[\p{Cc}\p{Co}\u{115F}\u{1160}\u{3164}\u{FFA0}\u{2800}\u{1D159}]', unicode: true);
final _formatting = RegExp(r'[\p{Cf}\p{Default_Ignorable_Code_Point}]', unicode: true);
final _brackets = RegExp(r'[\p{Ps}\p{Pe}]', unicode: true);

/// A letter, digit, mark of punctuation or symbol: combining marks alone are
/// no name.
final _drawn = RegExp(r'[\p{L}\p{N}\p{P}\p{S}]', unicode: true);

/// Same-device handoff for one [ZeconnectSession]: a wake, or the wallet
/// coming to the front, reads the mailbox; the wake of message 1 goes to
/// the app at once; and [confirm] returns to the app. Offers and refusals
/// arrive on [events] for the wallet's connect screen, an offer only while
/// the wallet is usable.
class SessionHandoff {
  /// [usable] says whether a pairing may start now: false while the wallet is
  /// locked. A [ZeconnectSession.pause]d session is never usable.
  SessionHandoff(this.session, {ZeconnectHandoff? handoff, bool Function()? usable})
      : handoff = handoff ?? ZeconnectHandoff.instance,
        _mayPair = usable {
    session.addListener(_sendWake);
    session.addListener(_release);
    _sub = this.handoff.events.listen(_onEvent);
    _life = AppLifecycleListener(onResume: () => unawaited(_front()));
  }

  final ZeconnectSession session;
  final ZeconnectHandoff handoff;
  final bool Function()? _mayPair;
  final _out = _Latest();
  late final StreamSubscription<HandoffEvent> _sub;
  late final AppLifecycleListener _life;
  bool _waking = false;
  int _screens = 0;

  /// The offer that waits until the wallet is [usable], or the refusal of two
  /// ([heldHandoff]). Memory only: an offer is a pairing secret.
  HandoffEvent? _held;

  /// Asks [usable] again each second while [_held] waits: with nothing paired
  /// the session does not notify.
  Timer? _waiting;

  /// Whether a pairing may start now.
  bool get usable => !session.paused && (_mayPair?.call() ?? true);

  /// Whether a connect screen is reading [events] now.
  bool get screenOpen => _screens > 0;

  /// A connect screen for this session is mounted, or was unmounted.
  void screenOpened() => _screens++;
  void screenClosed() {
    if (_screens > 0) _screens--;
  }

  /// [HandoffOffer]s, [HandoffRefusal]s, and a [WakeReceived] that moved
  /// a pairing in progress on (its screen shows the approval next). A wake
  /// while paired reads the mailbox ([ZeconnectSession.pollOnWake]) and is
  /// not passed on. A handoff refused while a pairing is open or in
  /// progress is no pairing attempt and is dropped;
  /// [concurrentOffersRefusal] always passes. While nobody listens one is
  /// held ([heldHandoff]).
  ///
  /// While the wallet is not [usable] an offer waits, and arrives here within
  /// a second of it being usable again. One whose expiry passed meanwhile is
  /// refused by the core when it is paired, with no request sent.
  Stream<HandoffEvent> get events => _out.stream;

  Future<void> _onEvent(HandoffEvent e) async {
    if (e is HandoffOffer || _concurrent(e)) {
      if (usable && _held == null) {
        _out.add(e);
      } else {
        holdOffer(e);
      }
      return;
    }
    if (e is HandoffRefusal) {
      final phase = session.connector?.phase;
      if (phase == null || phase == WalletPhase.idle) _out.add(e);
      return;
    }
    if (await _front()) _out.add(e);
  }

  /// Keeps [e], an offer or [concurrentOffersRefusal], until the wallet is
  /// [usable], and then passes it to [events]. An offer that arrives while a
  /// handed-over pairing is under way is refused with it (§2.2), also when
  /// that pairing ends before the wallet is usable.
  void holdOffer(HandoffEvent e) {
    final next = session.connector?.handedOverPairing ?? false ? concurrentOffersRefusal : e;
    final h = _held;
    _held = h == null ? next : heldHandoff(h, next, now: DateTime.now().millisecondsSinceEpoch ~/ 1000);
    _waiting ??= Timer.periodic(const Duration(seconds: 1), (_) => _release());
  }

  void _release() {
    final h = _held;
    if (h == null || !usable) return;
    _held = null;
    _waiting?.cancel();
    _waiting = null;
    _out.add(h);
  }

  /// The wallet is in front, by a wake or by the person: a pairing of §2.2
  /// in progress reads its next frame (§2.2, Turns); a paired session reads
  /// the mailbox ([ZeconnectSession.pollOnWake]). True for a pairing moved
  /// on.
  Future<bool> _front() async {
    final c = session.connector;
    if (c != null && c.phase == WalletPhase.handshaking) {
      await c.onForeground();
      return true;
    }
    await session.pollOnWake();
    return false;
  }

  /// Ends a handed-over pairing in progress, for [concurrentOffersRefusal]
  /// (§2.2): the offers that arrived together are refused with it.
  Future<void> refuseConcurrentOffers() async {
    await session.connector?.endHandedOverPairing();
  }

  /// Starts pairing from a handed-over [offer]; with the launching package
  /// on Android, or always on iOS, the person approves without a code.
  Future<Outcome<String>> pair(HandoffOffer offer) =>
      session.pair(offer.text, handedOver: true, returnPackage: offer.launchedFrom);

  /// What the approval screen names as the app returned to (§2.2). On
  /// Android the launching package's label and the package, "Label (package)",
  /// since any app may choose its label and only the package is unique; the
  /// system said that this app handed the offer over. On iOS the host of the
  /// app's return link, which the offer's sender wrote: nothing says who that
  /// was, or that it is the app at that host, so it is shown as a claim
  /// ([ZeconnectStrings.claimsToBe]). Null outside a pairing of §2.2.
  Future<String?> returnTarget() async {
    final c = session.connector;
    if (c == null || !c.handoff) return null;
    final pkg = session.returnPackage;
    if (pkg != null) return launcherName(await handoff.appLabel(pkg), pkg);
    final link = c.app?.returnLink;
    return link == null ? null : Uri.tryParse(link)?.host;
  }

  /// The person confirmed the code, or approved the app: confirms the
  /// pairing for [account] and, in a pairing of §2.2, returns to the app.
  /// When the return cannot be delivered the pairing is removed and the
  /// outcome is [Refused] with [HandoffUndelivered].
  Future<Outcome<HandoffReturn?>> confirm(String account) async {
    final pkg = session.returnPackage;
    final o = await session.confirm(account);
    if (o case Done(value: final ret?)) {
      if (!await handoff.deliverReturn(ret, toPackage: pkg)) {
        await session.disconnect();
        return const Refused(HandoffUndelivered());
      }
    }
    return o;
  }

  /// §2.2 turns: once message 1 is stored the app is woken. A wake that
  /// cannot be delivered ends the pairing, and a [HandoffRefusal] says so.
  Future<void> _sendWake() async {
    final c = session.connector;
    if (_waking || c == null || c.wake == null) return;
    _waking = true;
    try {
      final wake = c.takeWake()!;
      if (!await handoff.deliverWake(wake, toPackage: session.returnPackage)) {
        await session.reject();
        const u = HandoffUndelivered();
        _out.add(HandoffRefusal(u.reason, u));
      }
    } finally {
      _waking = false;
    }
  }

  Future<void> dispose() async {
    _life.dispose();
    _waiting?.cancel();
    _held = null;
    session.removeListener(_sendWake);
    session.removeListener(_release);
    await _sub.cancel();
    await _out.close();
  }
}
