/// Opens the review of each request the paired app sends, by itself, one
/// at a time.
library;

import 'dart:async';

import 'package:flutter/widgets.dart';

import '../session.dart';
import '../state.dart' show IncomingRequest, IncomingSwapRequest;
import 'review.dart';
import 'wallet_ui.dart';

/// Wraps the wallet's app (for example in `MaterialApp.builder`): the
/// oldest request not yet shown ([ZeconnectSession.nextUnsurfaced]) opens
/// its review on [navigatorKey]'s navigator, once, and the next one after
/// that review closes. Coming to the front reads the mailbox at once
/// ([ZeconnectSession.pollOnWake]), so a request the app just sent opens as
/// the wallet comes up.
class ZeconnectRequestSurfacer extends StatefulWidget {
  const ZeconnectRequestSurfacer({
    super.key,
    required this.session,
    required this.ui,
    required this.navigatorKey,
    required this.child,
    this.canSurface,
  });

  final ZeconnectSession session;
  final ZeconnectWalletUi ui;
  final GlobalKey<NavigatorState> navigatorKey;
  final Widget child;

  /// Whether a review may open now: false while the wallet is locked or
  /// one of its own flows must finish first. Asked again on every change of
  /// the session, which notifies at each poll, so a request held back opens
  /// within a poll of this turning true.
  final bool Function()? canSurface;

  @override
  State<ZeconnectRequestSurfacer> createState() => _SurfacerState();
}

class _SurfacerState extends State<ZeconnectRequestSurfacer> {
  late final AppLifecycleListener _life;
  bool _scheduled = false;

  @override
  void initState() {
    super.initState();
    widget.session.addListener(_surface);
    _life = AppLifecycleListener(onResume: () => unawaited(widget.session.pollOnWake()));
    _surface();
  }

  @override
  void didUpdateWidget(ZeconnectRequestSurfacer old) {
    super.didUpdateWidget(old);
    if (!identical(old.session, widget.session)) {
      old.session.removeListener(_surface);
      widget.session.addListener(_surface);
      _surface();
    }
  }

  @override
  void dispose() {
    widget.session.removeListener(_surface);
    _life.dispose();
    super.dispose();
  }

  bool get _allowed => widget.session.nextUnsurfaced != null && (widget.canSurface?.call() ?? true);

  void _surface() {
    if (_scheduled || !_allowed) return;
    _scheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _scheduled = false;
      final navigator = widget.navigatorKey.currentState;
      if (!mounted || navigator == null || !_allowed) return;
      final session = widget.session;
      final request = session.nextUnsurfaced;
      final id = switch (request) {
        IncomingRequest r => r.requestIdHex,
        IncomingSwapRequest r => r.requestIdHex,
        _ => null,
      };
      if (request == null || id == null) return;
      session.markSurfaced(id);
      unawaited(navigator.push(zeconnectReviewRoute(session, widget.ui, request)));
    });
    // A request arrives from a poll, with no frame of its own: ask for one,
    // or the callback waits for the next unrelated repaint.
    WidgetsBinding.instance.ensureVisualUpdate();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
