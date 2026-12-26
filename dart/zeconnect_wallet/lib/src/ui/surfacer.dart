/// Opens what apps send the wallet, by itself: the review of each request,
/// one at a time, and Connect an app for an offer another app on this phone
/// hands over.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../handoff_channel.dart';
import '../session.dart';
import '../state.dart' show IncomingRequest, IncomingSwapRequest;
import 'connect_screen.dart';
import 'review.dart';
import 'wallet_ui.dart';

/// Wraps the wallet's app (for example in `MaterialApp.builder`), on
/// [navigatorKey]'s navigator:
///
/// - the oldest request not yet shown ([ZeconnectSession.nextUnsurfaced])
///   opens its review, once, and the next one after that review closes;
/// - an offer handed over by another app on this phone (§2.1), or a
///   handoff refused before the core read it, opens Connect an app unless
///   one is open, which then takes it; while an approved request is being
///   paid ([ZeconnectSession.paying]) it waits for the answer;
/// - the wake and return of §2.2, and reading the mailbox when a wake
///   arrives or the wallet comes to the front, are done by the
///   [SessionHandoff] it holds for [session].
///
/// [openConnect] opens Connect an app from the wallet's own screens.
class ZeconnectRequestSurfacer extends StatefulWidget {
  const ZeconnectRequestSurfacer({
    super.key,
    required this.session,
    required this.ui,
    required this.navigatorKey,
    required this.child,
    this.canSurface,
    this.handoff,
  });

  final ZeconnectSession session;
  final ZeconnectWalletUi ui;
  final GlobalKey<NavigatorState> navigatorKey;
  final Widget child;

  /// Whether a screen may open by itself now: false while the wallet is
  /// locked or one of its own flows must finish first. Asked again on every
  /// change of the session, which notifies at each poll, so what was held
  /// back opens within a poll of this turning true. An offer handed over
  /// waits for it too when Connect an app is already open.
  final bool Function()? canSurface;

  /// The platform side of handoff; [ZeconnectHandoff.instance] when null.
  final ZeconnectHandoff? handoff;

  /// Opens Connect an app for the surfacer above [context].
  static Future<void> openConnect(BuildContext context) {
    final s = context.findAncestorStateOfType<_SurfacerState>();
    if (s == null) throw StateError('no ZeconnectRequestSurfacer above this context');
    return s._openConnect(null);
  }

  @override
  State<ZeconnectRequestSurfacer> createState() => _SurfacerState();
}

class _SurfacerState extends State<ZeconnectRequestSurfacer> {
  late SessionHandoff _handoff;
  late StreamSubscription<HandoffEvent> _events;
  bool _scheduled = false;

  /// An offer or refusal waiting for [ZeconnectRequestSurfacer.canSurface];
  /// a second offer makes it [concurrentOffersRefusal] ([heldHandoff]).
  HandoffEvent? _held;

  /// Asks [ZeconnectRequestSurfacer.canSurface] again each second while
  /// [_held] waits: with nothing paired the session does not notify.
  Timer? _waiting;

  @override
  void initState() {
    super.initState();
    _attach();
  }

  void _attach() {
    widget.session.addListener(_surface);
    _handoff = SessionHandoff(widget.session, handoff: widget.handoff, usable: () => _may);
    _events = _handoff.events.listen(_onEvent);
    _surface();
  }

  Future<void> _detach(ZeconnectSession session) async {
    session.removeListener(_surface);
    await _events.cancel();
    await _handoff.dispose();
  }

  @override
  void didUpdateWidget(ZeconnectRequestSurfacer old) {
    super.didUpdateWidget(old);
    if (!identical(old.session, widget.session) || !identical(old.handoff, widget.handoff)) {
      unawaited(_detach(old.session));
      _held = null;
      _attach();
    }
  }

  @override
  void dispose() {
    _waiting?.cancel();
    unawaited(_detach(widget.session));
    super.dispose();
  }

  bool get _may => widget.canSurface?.call() ?? true;

  /// Whether a held offer or refusal may open Connect an app now: as
  /// [_may], and not while an approved request is being paid, whose review
  /// stays in front until it is answered.
  bool get _mayConnect => _may && !widget.session.paying;

  /// An offer or refusal opens Connect an app; one already open reads its
  /// own events.
  void _onEvent(HandoffEvent e) {
    if (e is WakeReceived) return;
    final h = _held;
    _held = h == null ? e : heldHandoff(h, e, now: DateTime.now().millisecondsSinceEpoch ~/ 1000);
    _surface();
  }

  Future<void> _openConnect(HandoffEvent? event) async {
    final navigator = widget.navigatorKey.currentState;
    if (navigator == null) return;
    await navigator.push(MaterialPageRoute<void>(
      builder: (_) => ZeconnectConnectScreen(handoff: _handoff, ui: widget.ui, event: event),
    ));
  }

  void _surface() {
    if (_held != null && !_mayConnect) {
      _waiting ??= Timer.periodic(const Duration(seconds: 1), (_) => _surface());
      return;
    }
    _waiting?.cancel();
    _waiting = null;
    if (_scheduled || !_may || (_held == null && widget.session.nextUnsurfaced == null)) return;
    _scheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _scheduled = false;
      if (!mounted || widget.navigatorKey.currentState == null || !_may) return;
      final held = _held;
      if (held != null) {
        if (!_mayConnect) {
          _surface();
          return;
        }
        _held = null;
        if (!_handoff.screenOpen) unawaited(_openConnect(held));
        return;
      }
      final session = widget.session;
      final request = session.nextUnsurfaced;
      final id = switch (request) {
        IncomingRequest r => r.requestIdHex,
        IncomingSwapRequest r => r.requestIdHex,
        _ => null,
      };
      if (request == null || id == null) return;
      session.markSurfaced(id);
      unawaited(widget.navigatorKey.currentState!.push(zeconnectReviewRoute(session, widget.ui, request)));
    });
    // An event arrives from a poll or the platform, with no frame of its
    // own: ask for one, or the callback waits for the next unrelated repaint.
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
