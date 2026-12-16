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
import '../session.dart';
import 'keys.dart';
import 'review.dart';
import 'strings.dart';
import 'wallet_ui.dart';

class ZeconnectConnectScreen extends StatefulWidget {
  const ZeconnectConnectScreen({super.key, required this.session, required this.ui, this.handoff});

  final ZeconnectSession session;
  final ZeconnectWalletUi ui;

  /// An offer an app on this phone handed over (§2.1): pairing starts at
  /// once, and the confirmation code, or the approval of §2.2, is the
  /// person's consent.
  final HandedOverOffer? handoff;

  @override
  State<ZeconnectConnectScreen> createState() => _ConnectScreenState();
}

class _ConnectScreenState extends State<ZeconnectConnectScreen> {
  final _offer = TextEditingController();
  late final AppLifecycleListener _life;
  String? _error;
  bool _busy = false;

  /// Android: the label of the app a pairing of §2.2 returns to.
  String? _fromLabel;

  /// Rebuilds each second while a pairing of §2.2 awaits approval, for the
  /// time left on Approve.
  Timer? _tick;
  bool _waking = false;

  ZeconnectSession get _session => widget.session;
  ZeconnectStrings get _s => widget.ui.strings;
  String get _walletName => walletNameOf(_session, _s.thisWallet);

  @override
  void initState() {
    super.initState();
    _session.addListener(_onSession);
    // Each side reads the mailbox for a pairing of §2.2 only while in front
    // (§2.2, Turns): coming back to the front is the wallet's turn.
    _life = AppLifecycleListener(onResume: () {
      final c = _session.connector;
      if (c != null && c.phase == WalletPhase.handshaking) unawaited(c.onForeground());
    });
    unawaited(_open().then((_) {
      if (widget.handoff != null) return _takeHandoff(widget.handoff!);
    }));
  }

  @override
  void dispose() {
    _session.removeListener(_onSession);
    _life.dispose();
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
    unawaited(_sendWake());
    final c = _session.connector;
    final approving = c != null && c.phase == WalletPhase.confirming && c.handoff;
    if (approving && _tick == null) {
      _tick = Timer.periodic(const Duration(seconds: 1), (_) {
        if (mounted) setState(() {});
      });
    } else if (!approving) {
      _tick?.cancel();
      _tick = null;
    }
  }

  /// §2.2 turns: once message 1 is stored the app is woken. A wake that
  /// cannot be delivered ends the pairing: the app would never answer.
  Future<void> _sendWake() async {
    final c = _session.connector;
    if (_waking || c == null || c.wake == null) return;
    _waking = true;
    try {
      final wake = c.takeWake()!;
      final sent = await _deliver(AppReturn(link: wake.link, text: wake.text, package: _session.returnPackage));
      if (!sent) {
        await _session.reject();
        if (mounted) setState(() => _error = _s.wakeUndelivered);
      }
    } finally {
      _waking = false;
    }
  }

  Future<bool> _deliver(AppReturn r) async {
    try {
      return await widget.ui.returnToApp(r);
    } on Object {
      return false;
    }
  }

  /// A handed-over offer pairs at once. A refused one is shown only while
  /// nothing is paired or pairing: over a session it is no pairing attempt.
  Future<void> _takeHandoff(HandedOverOffer h) async {
    if (!mounted) return;
    if (h.refused case final why?) {
      final phase = _session.connector?.phase;
      if (phase == null || phase == WalletPhase.idle) setState(() => _error = why);
      return;
    }
    await _pair(h.text!, handedOver: true, from: h.returnPackage);
  }

  /// [from]: the package that handed the offer over and shared its
  /// identity; with it the app can be approved without a code (§2.2).
  Future<void> _pair(String text, {bool handedOver = false, String? from}) async {
    setState(() {
      _busy = true;
      _error = null;
      _fromLabel = null;
    });
    final o = await _session.pair(text, handedOver: handedOver, returnPackage: from);
    String? label;
    if (from != null) {
      try {
        label = await widget.ui.appLabel(from);
      } on Object {
        label = null;
      }
    }
    if (!mounted) return;
    setState(() {
      _busy = false;
      _fromLabel = label ?? from;
      if (o case Refused(:final cause)) _error = _s.error(cause, _walletName);
    });
  }

  Future<void> _confirm() async {
    final account = widget.ui.accountId;
    if (account == null) {
      setState(() => _error = _s.noAccount);
      return;
    }
    final pkg = _session.returnPackage;
    setState(() => _busy = true);
    final Outcome<HandoffReturn?> o;
    try {
      o = await _session.confirm(account);
    } on Object catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = _s.error(e, _walletName);
        });
      }
      return;
    }
    if (o case Done(value: final ret?)) {
      final returned = await _deliver(AppReturn(link: ret.link, text: ret.retText, package: pkg));
      // The app never learns of an approval that does not reach it: the
      // session is dropped.
      if (!returned) await _session.disconnect();
      if (mounted && !returned) setState(() => _error = _s.returnUndelivered(_walletName));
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
                      if (text != null && mounted) await _pair(text);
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
            onPressed: _busy ? null : () => _pair(_offer.text),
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
        // iOS returns through the app's Universal Link: its host is the
        // app. Android names the package that handed the offer over.
        final source = _fromLabel ?? Uri.tryParse(c.app?.returnLink ?? '')?.host ?? s.anAppOnThisPhone;
        return [
          Text(s.approveAppQuestion(c.app?.appName ?? s.theApp, _walletName),
              textAlign: TextAlign.center, style: t.textTheme.titleLarge),
          const SizedBox(height: 12),
          Text(s.openedFrom(source.isEmpty ? s.anAppOnThisPhone : source, _walletName),
              key: ZeconnectKeys.openedFrom, textAlign: TextAlign.center, style: t.textTheme.bodyLarge),
          const SizedBox(height: 24),
          FilledButton(
            key: ZeconnectKeys.approve,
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
          FilledButton(key: ZeconnectKeys.confirm, onPressed: _busy ? null : _confirm, child: Text(s.codesMatch)),
          const SizedBox(height: 8),
          OutlinedButton(key: ZeconnectKeys.reject, onPressed: _busy ? null : () => _act(_session.reject), child: Text(s.codesDiffer)),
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
                  title: Text(s.swapTo(r.payment.asset, r.payment.chain)),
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
