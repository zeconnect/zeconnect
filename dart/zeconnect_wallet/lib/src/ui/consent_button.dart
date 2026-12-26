/// The button of an action that pays or pairs.
library;

import 'package:flutter/material.dart';

/// A [FilledButton] that takes a tap only once it has been live, on a fully
/// opened and uncovered screen, for [armsAfter]. A tap aimed at what the
/// screen showed before therefore never approves anything: the wait starts
/// again whenever [onPressed] turns non-null, [buttonKey] changes, the
/// screen is uncovered, or the app comes back to the front.
class ConsentButton extends StatefulWidget {
  const ConsentButton({super.key, required this.buttonKey, required this.onPressed, required this.child});

  /// The key of the button itself, which names the action.
  final Key buttonKey;
  final VoidCallback? onPressed;
  final Widget child;

  static const armsAfter = Duration(milliseconds: 800);

  @override
  State<ConsentButton> createState() => _ConsentButtonState();
}

class _ConsentButtonState extends State<ConsentButton> with SingleTickerProviderStateMixin {
  /// Runs while the button waits. Preserved, so reduced motion does not
  /// shorten it.
  late final AnimationController _wait =
      AnimationController(vsync: this, duration: ConsentButton.armsAfter, animationBehavior: AnimationBehavior.preserve)
        ..addStatusListener((status) {
          if (status.isCompleted) setState(() {});
        });
  late final AppLifecycleListener _lifecycle;
  ModalRoute<Object?>? _route;

  @override
  void initState() {
    super.initState();
    _lifecycle = AppLifecycleListener(onResume: () => setState(_restart));
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final route = ModalRoute.of(context);
    if (route != _route) {
      _route?.animation?.removeStatusListener(_onRoute);
      _route = route;
      route?.animation?.addStatusListener(_onRoute);
    }
    _update();
  }

  @override
  void didUpdateWidget(ConsentButton old) {
    super.didUpdateWidget(old);
    if (widget.buttonKey != old.buttonKey) _wait.reset();
    _update();
  }

  @override
  void dispose() {
    _route?.animation?.removeStatusListener(_onRoute);
    _lifecycle.dispose();
    _wait.dispose();
    super.dispose();
  }

  void _onRoute(AnimationStatus _) => setState(_update);

  void _restart() {
    _wait.reset();
    _update();
  }

  /// Runs the wait while the button can be seen and is live; resets it
  /// otherwise.
  void _update() {
    final route = _route;
    final open = route == null || (route.isCurrent && (route.animation?.isCompleted ?? true));
    if (!open || widget.onPressed == null) {
      _wait.reset();
    } else if (_wait.isDismissed) {
      _wait.forward();
    }
  }

  @override
  Widget build(BuildContext context) => FilledButton(
        key: widget.buttonKey,
        onPressed: _wait.isCompleted ? widget.onPressed : null,
        child: widget.child,
      );
}
