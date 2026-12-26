/// Connect an app: pair from an app's `zeconnect1:` code (scanned, pasted
/// or handed over by an app on this phone), compare the confirmation code
/// (§4.4) or approve the app without one (§2.2), then the connection, its
/// waiting requests, and Disconnect.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../connector.dart';
import '../ffi/zeconnect_ffi.dart' show HandoffReturn;
import '../records.dart' show requestTotalZat;
import '../handoff.dart' show ConcurrentOffers;
import '../handoff_channel.dart';
import '../session.dart';
import 'consent_button.dart';
import 'keys.dart';
import 'review.dart';
import 'strings.dart';
import 'wallet_ui.dart';

class ZeconnectConnectScreen extends StatefulWidget {
  const ZeconnectConnectScreen({super.key, required this.handoff, required this.ui, this.event});

  /// The session, and the same-device handoff that hands it offers, wakes
  /// the app and returns to it (§2.1, §2.2).
  final SessionHandoff handoff;
  final ZeconnectWalletUi ui;

  /// What opened the screen: a [HandoffOffer] pairs at once, and the
  /// confirmation code, or the approval of §2.2, is the person's consent;
  /// a [HandoffRefusal] is shown. Later ones arrive on [SessionHandoff.events].
  final HandoffEvent? event;

  @override
  State<ZeconnectConnectScreen> createState() => _ConnectScreenState();
}

class _ConnectScreenState extends State<ZeconnectConnectScreen> {
  final _offer = TextEditingController();
  late final StreamSubscription<HandoffEvent> _events;
  String? _error;
  bool _busy = false;

  /// The app a pairing of §2.2 returns to ([SessionHandoff.returnTarget]).
  String? _target;
  bool _targetAsked = false;

  /// Rebuilds each second while a pairing of §2.2 awaits approval, for the
  /// time left on Approve.
  Timer? _tick;

  SessionHandoff get _handoff => widget.handoff;
  ZeconnectSession get _session => widget.handoff.session;
  ZeconnectStrings get _s => widget.ui.strings;
  String get _walletName => walletNameOf(_session, _s.thisWallet);

  @override
  void initState() {
    super.initState();
    _handoff.screenOpened();
    _session.addListener(_onSession);
    _events = _handoff.events.listen(_onEvent);
    unawaited(_open().then((_) {
      if (widget.event case final e?) return _onEvent(e);
    }));
  }

  @override
  void dispose() {
    _handoff.screenClosed();
    _session.removeListener(_onSession);
    unawaited(_events.cancel());
    _tick?.cancel();
    _offer.dispose();
    super.dispose();
  }

  Future<void> _open() async {
    try {
      await _session.ensureOpen();
    } on Object catch (e) {
      if (mounted) setState(() => _error = _s.error(e, _walletName));
    }
  }

  void _onSession() {
    if (!mounted) return;
    final c = _session.connector;
    final approving = c != null && c.phase == WalletPhase.confirming && c.handoff;
    if (approving && _tick == null) {
      _tick = Timer.periodic(const Duration(seconds: 1), (_) {
        if (mounted) setState(() {});
      });
    } else if (!approving) {
      _tick?.cancel();
      _tick = null;
      _target = null;
      _targetAsked = false;
    }
    if (approving && !_targetAsked) {
      _targetAsked = true;
      unawaited(_handoff.returnTarget().then((t) {
        if (mounted) setState(() => _target = t);
      }));
    }
  }

  /// A handed-over offer pairs at once; a refusal, or a wake no app took,
  /// is shown. [SessionHandoff] has already dropped what this screen must
  /// not see.
  Future<void> _onEvent(HandoffEvent e) async {
    if (!mounted) return;
    switch (e) {
      case HandoffOffer():
        // The wallet was locked while the session opened.
        if (!_handoff.usable) return _handoff.holdOffer(e);
        await _pair(() => _handoff.pair(e));
      case HandoffRefusal(cause: ConcurrentOffers()):
        await _handoff.refuseConcurrentOffers();
        if (mounted) setState(() => _error = _s.refusal(e));
      case HandoffRefusal():
        setState(() => _error = _s.refusal(e));
      case WakeReceived():
        break;
    }
  }

  Future<void> _pair(Future<Outcome<String>> Function() pair) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    final o = await pair();
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (o case Refused(:final cause)) _error = _s.error(cause, _walletName);
    });
  }

  /// The codes match, or the person approved the app; in a pairing of §2.2
  /// [SessionHandoff.confirm] returns to it, and removes the pairing when
  /// no app takes the return.
  Future<void> _confirm() async {
    final account = widget.ui.accountId;
    if (account == null) {
      setState(() => _error = _s.noAccount);
      return;
    }
    setState(() => _busy = true);
    Outcome<HandoffReturn?> o;
    try {
      o = await _handoff.confirm(account);
    } on Object catch (e) {
      o = Refused(e);
    }
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (o case Refused(:final cause)) _error = _s.error(cause, _walletName);
    });
  }

  Future<void> _act(Future<Outcome<void>> Function() f) async {
    setState(() => _busy = true);
    Outcome<void> o;
    try {
      o = await f();
    } on Object catch (e) {
      o = Refused(e);
    }
    if (!mounted) return;
    setState(() {
      _busy = false;
      if (o case Refused(:final cause)) _error = _s.error(cause, _walletName);
    });
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(_s.connectTitle)),
      body: SafeArea(
        child: ListenableBuilder(
          listenable: _session,
          builder: (context, _) {
            final c = _session.connector;
            return ListView(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 24),
              children: [
                if (_session.unavailable case final u?)
                  Text(_s.unavailable(u), key: ZeconnectKeys.unavailable, textAlign: TextAlign.center)
                else if (c == null)
                  const Center(child: CircularProgressIndicator())
                else
                  ..._body(context, c),
                if (_error case final e?) ...[
                  const SizedBox(height: 16),
                  Text(e,
                      key: ZeconnectKeys.error,
                      textAlign: TextAlign.center,
                      style: t.textTheme.bodyMedium?.copyWith(color: t.colorScheme.error)),
                ],
              ],
            );
          },
        ),
      ),
    );
  }

  List<Widget> _body(BuildContext context, WalletConnector c) {
    final t = Theme.of(context);
    final s = _s;
    switch (c.phase) {
      case WalletPhase.idle:
        final scan = widget.ui.scanOffer;
        return [
          if (c.ended == SessionEnd.byApp) ...[
            Card(
              key: ZeconnectKeys.endedByApp,
              child: Padding(padding: const EdgeInsets.all(16), child: Text(s.endedByApp)),
            ),
            const SizedBox(height: 16),
          ],
          Text(s.intro, textAlign: TextAlign.center, style: t.textTheme.bodyLarge),
          const SizedBox(height: 24),
          if (scan != null) ...[
            FilledButton.icon(
              key: ZeconnectKeys.scan,
              onPressed: _busy
                  ? null
                  : () async {
                      final text = await scan(context);
                      if (text != null && mounted) await _pair(() => _session.pair(text));
                    },
              icon: const Icon(Icons.qr_code_scanner),
              label: Text(s.scanCode),
            ),
            const SizedBox(height: 24),
          ],
          TextField(
            key: ZeconnectKeys.offerField,
            controller: _offer,
            autocorrect: false,
            enableSuggestions: false,
            decoration: InputDecoration(labelText: scan != null ? s.pasteCode : s.pasteCodeOnly),
          ),
          const SizedBox(height: 12),
          OutlinedButton(
            key: ZeconnectKeys.pasteConnect,
            onPressed: _busy ? null : () => _pair(() => _session.pair(_offer.text)),
            child: Text(s.connect),
          ),
        ];
      case WalletPhase.handshaking:
        return [
          Text(s.connectingTo(c.offerAppName ?? s.theApp),
              textAlign: TextAlign.center, style: t.textTheme.titleMedium),
          const SizedBox(height: 24),
          const Center(child: CircularProgressIndicator()),
          const SizedBox(height: 24),
          OutlinedButton(key: ZeconnectKeys.cancel, onPressed: () => _act(_session.reject), child: Text(s.cancel)),
        ];
      case WalletPhase.confirming when c.handoff:
        final left = c.approveSecondsLeft ?? 0;
        final clock = '${left ~/ 60}:${(left % 60).toString().padLeft(2, '0')}';
        final target = _target ?? '';
        // Android says which app handed the offer over; on iOS the host is the
        // offer's own word (§2.2).
        final source = _session.returnPackage == null
            ? s.claimsToBe(target, _walletName)
            : s.openedFrom(target.isEmpty ? s.anAppOnThisPhone : target, _walletName);
        return [
          Text(s.approveAppQuestion(c.app?.appName ?? s.theApp, _walletName),
              textAlign: TextAlign.center, style: t.textTheme.titleLarge),
          const SizedBox(height: 12),
          Text(source,
              key: ZeconnectKeys.openedFrom, textAlign: TextAlign.center, style: t.textTheme.bodyLarge),
          const SizedBox(height: 24),
          ConsentButton(
            buttonKey: ZeconnectKeys.approve,
            onPressed: left > 0 && !_busy ? _confirm : null,
            child: Text(s.approveWithin(clock)),
          ),
          const SizedBox(height: 8),
          OutlinedButton(key: ZeconnectKeys.reject, onPressed: _busy ? null : () => _act(_session.reject), child: Text(s.reject)),
        ];
      case WalletPhase.confirming:
        return [
          Text(s.appShowsCode(c.app?.appName ?? s.theApp), textAlign: TextAlign.center, style: t.textTheme.bodyLarge),
          const SizedBox(height: 12),
          Text(c.confirmationCode ?? '',
              key: ZeconnectKeys.code,
              textAlign: TextAlign.center,
              style: t.textTheme.displaySmall?.copyWith(color: t.colorScheme.primary, letterSpacing: 4)),
          const SizedBox(height: 24),
          ConsentButton(buttonKey: ZeconnectKeys.confirm, onPressed: _busy ? null : _confirm, child: Text(s.codesMatch)),
          const SizedBox(height: 8),
          OutlinedButton(key: ZeconnectKeys.reject, onPressed: _busy ? null : () => _act(_session.reject), child: Text(s.codesDiffer)),
        ];
      case WalletPhase.paired when c.endingByApp:
        // The app's Revoke is read; what it sent before is still to be.
        return [
          Card(
            key: ZeconnectKeys.endedByApp,
            child: Padding(padding: const EdgeInsets.all(16), child: Text(s.endedByApp)),
          ),
          const SizedBox(height: 24),
          OutlinedButton(
            key: ZeconnectKeys.disconnect,
            onPressed: _busy ? null : () => _act(_session.disconnect),
            child: Text(s.disconnect),
          ),
        ];
      case WalletPhase.paired:
        final ui = widget.ui;
        return [
          Text(s.connectedTo(c.app?.appName ?? s.anApp),
              key: ZeconnectKeys.paired, textAlign: TextAlign.center, style: t.textTheme.titleLarge),
          const SizedBox(height: 24),
          Text(s.paymentRequests, style: t.textTheme.titleSmall),
          const SizedBox(height: 8),
          if (c.requests.isEmpty && c.swapRequests.isEmpty)
            Text(s.noPaymentRequests, style: t.textTheme.bodyMedium)
          else ...[
            for (final r in c.requests)
              Card(
                child: ListTile(
                  key: ZeconnectKeys.request(r.requestIdHex),
                  title: Text(s.payees(r.payments.length)),
                  trailing: Text(ui.formatZat(requestTotalZat(r.payments))),
                  onTap: () => Navigator.of(context).push(zeconnectReviewRoute(_session, ui, r)),
                ),
              ),
            for (final r in c.swapRequests)
              Card(
                child: ListTile(
                  key: ZeconnectKeys.swapRequest(r.requestIdHex),
                  title: Text(s.swapPayment),
                  trailing: Text(ui.formatZat(r.payment.zat)),
                  onTap: () => Navigator.of(context).push(zeconnectReviewRoute(_session, ui, r)),
                ),
              ),
          ],
          if (c.lastError case final e?) ...[
            const SizedBox(height: 12),
            Text(s.error(e, _walletName), key: ZeconnectKeys.lastError, style: t.textTheme.bodySmall),
          ],
          const SizedBox(height: 24),
          OutlinedButton(
            key: ZeconnectKeys.disconnect,
            onPressed: _busy ? null : () => _act(_session.disconnect),
            child: Text(s.disconnect),
          ),
        ];
    }
  }
}
