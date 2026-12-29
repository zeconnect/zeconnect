/// The review of one request: a payment request (§6.2) or a swap payment
/// request (SWAP §2), approved or declined by the person, then the answer
/// the app was given.
///
/// The wallet's proposal or quote is taken when the review opens, so the
/// fee shown is the fee signed. One review is open at a time
/// ([ZeconnectSession.reviewOpened]). Leaving the review before answering
/// releases the proposal and leaves the request queued: it is listed on
/// [ZeconnectConnectScreen] until answered.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../connector.dart';
import '../ffi/zeconnect_ffi.dart' show CheckedPayment;
import '../records.dart' show clipReason;
import '../session.dart';
import '../state.dart' show IncomingRequest, IncomingSwapRequest, hexOf;
import 'consent_button.dart';
import 'keys.dart';
import 'strings.dart';
import 'wallet_ui.dart';

/// The review of a payment request.
class ZeconnectPaymentReview extends StatefulWidget {
  const ZeconnectPaymentReview({super.key, required this.session, required this.ui, required this.request});
  final ZeconnectSession session;
  final ZeconnectWalletUi ui;
  final IncomingRequest request;

  @override
  State<ZeconnectPaymentReview> createState() => _PaymentReviewState();
}

/// The review of a swap payment request.
class ZeconnectSwapReview extends StatefulWidget {
  const ZeconnectSwapReview({super.key, required this.session, required this.ui, required this.request});
  final ZeconnectSession session;
  final ZeconnectWalletUi ui;
  final IncomingSwapRequest request;

  @override
  State<ZeconnectSwapReview> createState() => _SwapReviewState();
}

/// The route [ZeconnectRequestSurfacer] and [ZeconnectConnectScreen] open
/// for [request], an [IncomingRequest] or an [IncomingSwapRequest].
Route<void> zeconnectReviewRoute(ZeconnectSession session, ZeconnectWalletUi ui, Object request) =>
    MaterialPageRoute<void>(
      builder: (_) => switch (request) {
        IncomingRequest r => ZeconnectPaymentReview(session: session, ui: ui, request: r),
        IncomingSwapRequest r => ZeconnectSwapReview(session: session, ui: ui, request: r),
        _ => throw ArgumentError.value(request, 'request', 'not a zeconnect request'),
      },
    );

/// What the two reviews share: the proposal's lifetime, the request code,
/// declining, refusing, approving, and the request ending under the
/// review. [P] is the wallet's proposal: [PreparedPayment] or
/// [PreparedSwap].
abstract class _ReviewState<W extends StatefulWidget, P> extends State<W> {
  ZeconnectSession get session;
  ZeconnectWalletUi get ui;
  Uint8List get requestId;
  String get requestIdHex;

  /// Whether the request is still waiting in the connector's queue.
  bool get queued;
  Future<P> prepare(String account);
  Future<void> Function()? releaseOf(P p);

  /// Why [p] cannot be shown or approved now, or null.
  String? refusal(P p) => null;
  Future<Answer> pay(P p);
  Future<Outcome<void>> answer(Answer a);
  Widget review(BuildContext context, String appName);
  Key get answerKey;

  ZeconnectStrings get s => ui.strings;
  String get walletName => walletNameOf(session, s.thisWallet);

  P? prepared;

  /// Why the wallet cannot pay, once known.
  String? cannot;
  bool preparing = true;

  /// An answer is being sent, or the send is running.
  bool sending = false;

  /// Set when the person approved: the status view shows while sending.
  bool approving = false;
  Answer? answered;

  /// The request ended under the review (the app revoked, the wallet
  /// disconnected, it expired or was withdrawn): nothing more is sent.
  bool gone = false;

  /// How it ended, when it expired or the app withdrew it.
  SigningBar? how;

  /// The proposal was handed to [pay] or released: never released again.
  bool _settled = false;

  /// The §6.2.1 code, null when the session cannot derive it.
  String? code;

  /// Why the last answer could not be sent (the record could not be
  /// written); the person can try again.
  String? failed;

  /// The approval ended with nothing signed and nothing sent to the app
  /// ([RecordsUnreadable]); the request stays queued.
  bool unanswered = false;

  @override
  void initState() {
    super.initState();
    session.reviewOpened(requestIdHex);
    session.addListener(_onSession);
    try {
      code = session.connector?.requestCode(requestId);
    } on Object {
      code = null;
    }
    // Signing began, in an earlier run or on another screen: there is nothing
    // left to decide, and a transaction for it may exist.
    if (session.connector?.signingBar(requestId) == SigningBar.begun) {
      preparing = false;
      answered = BuiltUnsent(reason: s.sendOutcomeUnknown);
      return;
    }
    _prepare();
  }

  @override
  void dispose() {
    session.removeListener(_onSession);
    _release();
    session.reviewClosed();
    super.dispose();
  }

  void _onSession() {
    if (!mounted || gone || sending || answered != null || queued) return;
    _release();
    setState(_end);
  }

  void _end() {
    gone = true;
    how = session.connector?.signingBar(requestId);
  }

  void _release() {
    final p = prepared;
    if (p == null || _settled) return;
    _settled = true;
    final r = releaseOf(p);
    if (r != null) unawaited(r());
  }

  Future<void> _prepare() async {
    final account = session.account;
    P? p;
    String? why;
    if (account == null) {
      why = s.noAccountForApp;
    } else {
      try {
        p = await prepare(account);
      } on CannotPay catch (e) {
        why = e.reason;
      } on Object {
        why = s.walletCannotPay(walletName);
      }
    }
    final ended = !queued;
    if (p != null) {
      why = refusal(p);
      if (why != null || !mounted || gone || ended) {
        prepared = p;
        _release();
        p = null;
      }
    }
    if (!mounted) return;
    setState(() {
      prepared = p;
      cannot = why;
      preparing = false;
      if (ended && !gone) _end();
    });
  }

  /// Sends [a] without signing anything; on a store that refuses the
  /// record, says so and lets the person try again. A proposal is released
  /// once the answer is sent, so a failed decline leaves Approve with a
  /// live one.
  Future<void> _answerUnsigned(Answer a) async {
    setState(() {
      sending = true;
      failed = null;
    });
    final Outcome<void> sent;
    try {
      sent = await answer(a);
    } on Object {
      if (mounted) {
        setState(() {
          sending = false;
          failed = s.answerNotSaved;
        });
      }
      return;
    }
    _release();
    final begun = sent is Refused<void> &&
        switch (sent.cause) { SigningRefused(:final bar) => bar == SigningBar.begun, _ => false };
    if (mounted) setState(() => answered = begun ? BuiltUnsent(reason: s.sendOutcomeUnknown) : a);
  }

  Future<void> decline() => _answerUnsigned(const Declined());

  Future<void> notBuilt() => _answerUnsigned(NotBuilt(clipReason(cannot ?? s.walletCannotPay(walletName))));

  Future<void> approve() async {
    final p = prepared as P;
    if (!queued) {
      _release();
      setState(_end);
      return;
    }
    final late = refusal(p);
    if (late != null) {
      _release();
      setState(() {
        prepared = null;
        cannot = late;
      });
      await _answerUnsigned(NotBuilt(clipReason(late)));
      return;
    }
    _settled = true;
    setState(() {
      sending = true;
      approving = true;
    });
    Answer a;
    try {
      a = await pay(p);
    } on RecordsUnreadable {
      if (mounted) setState(() => unanswered = true);
      return;
    } on Object {
      // The send may have run; the session's record says signing, which a
      // restart answers builtUnsent. Shown as in doubt.
      a = BuiltUnsent(reason: s.sendOutcomeUnknown);
    }
    if (mounted) setState(() => answered = a);
  }

  @override
  Widget build(BuildContext context) {
    final appName = session.connector?.app?.appName ?? s.theApp;
    final a = answered;
    return PopScope(
      canPop: !sending || a != null || unanswered,
      child: gone
          ? _Ended(strings: s, body: s.requestEnded(how, appName))
          : unanswered
              ? _StatusScaffold(
                  icon: Icons.error_outline,
                  title: s.notAnsweredTitle,
                  body: s.recordsUnreadableBody(walletName),
                  bodyKey: answerKey,
                  done: s.done,
                )
              : a != null || approving
                  ? _AnswerStatus(answer: a, answerKey: answerKey, strings: s)
                  : Builder(builder: (context) => review(context, appName)),
    );
  }

  /// The request code, the payees or swap, then the proposal and the two
  /// buttons, which appear together once the wallet has prepared; until then
  /// [working] shows and Back leaves the request listed. The buttons stand
  /// side by side, so a notice added above them moves neither to where the
  /// other was.
  Widget scaffold(
    BuildContext context, {
    required Key key,
    required String title,
    required String lead,
    required List<Widget> request,
    required List<Widget> proposal,
    required String working,
    required Key approveKey,
    required Key notBuiltKey,
    required Key declineKey,
    required String appName,
  }) {
    final t = Theme.of(context);
    final (label, onPressed, k) = prepared != null
        ? (s.approveAndSend, approve, approveKey)
        : (s.tellCannotPay(appName), notBuilt, notBuiltKey);
    return Scaffold(
      key: key,
      appBar: AppBar(title: Text(title)),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
          children: [
            Text(lead, textAlign: TextAlign.center, style: t.textTheme.bodyLarge),
            Text(s.appClaim(appName),
                key: ZeconnectKeys.appClaim, textAlign: TextAlign.center, style: t.textTheme.bodySmall),
            if (code case final c?) ...[
              const SizedBox(height: 12),
              _RequestCode(code: c, hint: s.requestCodeHint(appName), label: s.requestCode),
            ],
            const SizedBox(height: 12),
            ...request,
            const SizedBox(height: 12),
            if (preparing)
              Padding(
                padding: const EdgeInsets.all(16),
                child: Column(children: [
                  const CircularProgressIndicator(),
                  const SizedBox(height: 12),
                  Text(working, textAlign: TextAlign.center, style: t.textTheme.bodyMedium),
                ]),
              )
            else ...[
              ...proposal,
              if (failed case final f?) ...[
                const SizedBox(height: 8),
                _Notice(text: f, key: ZeconnectKeys.answerFailed, error: true),
              ],
              const SizedBox(height: 24),
              Row(children: [
                Expanded(
                  child: OutlinedButton(
                    key: declineKey,
                    onPressed: sending ? null : decline,
                    child: Text(s.decline, textAlign: TextAlign.center),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: ConsentButton(
                    buttonKey: k,
                    onPressed: sending ? null : onPressed,
                    child: Text(label, textAlign: TextAlign.center),
                  ),
                ),
              ]),
            ],
          ],
        ),
      ),
    );
  }
}

class _PaymentReviewState extends _ReviewState<ZeconnectPaymentReview, PreparedPayment> {
  @override
  ZeconnectSession get session => widget.session;
  @override
  ZeconnectWalletUi get ui => widget.ui;
  @override
  Uint8List get requestId => widget.request.requestId;
  @override
  String get requestIdHex => widget.request.requestIdHex;
  @override
  bool get queued =>
      session.connector?.requests.any((r) => r.requestIdHex == requestIdHex) ?? false;
  @override
  Key get answerKey => ZeconnectKeys.answer;

  @override
  Future<PreparedPayment> prepare(String account) => ui.preparePayment(widget.request, account);
  @override
  Future<void> Function()? releaseOf(PreparedPayment p) => p.release;
  @override
  Future<Answer> pay(PreparedPayment p) => session.payAndAnswer(requestId, p.send, release: p.release);
  @override
  Future<Outcome<void>> answer(Answer a) => session.answer(requestId, a);

  @override
  Widget review(BuildContext context, String appName) {
    final p = prepared;
    return scaffold(
      context,
      key: ZeconnectKeys.review(requestIdHex),
      title: s.reviewPaymentTitle,
      lead: s.asksToPay(appName),
      appName: appName,
      request: [
        for (final (i, pay) in widget.request.payments.indexed) _Payee(index: i, payment: pay, appName: appName, ui: ui),
      ],
      proposal: [
        if (p != null)
          Card(
            child: Column(children: [
              _Row(label: s.networkFee, value: ui.formatZat(p.feeZat), valueKey: ZeconnectKeys.fee),
              const Divider(height: 1),
              _Row(label: s.total, value: ui.formatZat(p.totalZat), valueKey: ZeconnectKeys.total, strong: true),
            ]),
          )
        else if (cannot case final why?)
          _Notice(text: s.cannotPay(walletName, why), key: ZeconnectKeys.cannot, error: true),
      ],
      working: s.workingOutFee,
      approveKey: ZeconnectKeys.approve,
      notBuiltKey: ZeconnectKeys.notBuilt,
      declineKey: ZeconnectKeys.decline,
    );
  }
}

class _SwapReviewState extends _ReviewState<ZeconnectSwapReview, PreparedSwap> {
  @override
  ZeconnectSession get session => widget.session;
  @override
  ZeconnectWalletUi get ui => widget.ui;
  @override
  Uint8List get requestId => widget.request.requestId;
  @override
  String get requestIdHex => widget.request.requestIdHex;
  @override
  bool get queued =>
      session.connector?.swapRequests.any((r) => r.requestIdHex == requestIdHex) ?? false;
  @override
  Key get answerKey => ZeconnectKeys.swapAnswer;

  /// Whether the quote has stopped being honoured.
  bool _expired(PreparedSwap p) {
    final by = p.expiresAt;
    return by != null && !DateTime.now().isBefore(by);
  }

  @override
  Future<PreparedSwap> prepare(String account) => ui.prepareSwap(widget.request, account);
  @override
  Future<void> Function()? releaseOf(PreparedSwap p) => p.release;
  @override
  String? refusal(PreparedSwap p) =>
      !_expired(p) ? null : (preparing ? s.quoteExpiredBeforeShown : s.quoteExpiredBeforeApproval);
  @override
  Future<Answer> pay(PreparedSwap p) =>
      session.paySwapAndAnswer(requestId, p.deposit, p.send, expiresAt: p.expiresAt, release: p.release);
  @override
  Future<Outcome<void>> answer(Answer a) => session.answerSwap(requestId, a);

  @override
  Widget review(BuildContext context, String appName) {
    final r = widget.request.payment;
    final p = prepared;
    return scaffold(
      context,
      key: ZeconnectKeys.swapReview(requestIdHex),
      title: s.reviewSwapTitle,
      lead: s.asksToSwap(appName),
      appName: appName,
      request: [
        Card(
          child: Column(children: [
            // The label is the app's claim: beside the recipient, never
            // instead of it (SWAP §2 rule 4).
            if (r.label.isNotEmpty) _Row(label: s.namedBy(appName), value: r.label, valueKey: ZeconnectKeys.swapLabel),
            _Row(label: s.recipient, value: shownRecipient(r.recipient), valueKey: ZeconnectKeys.swapRecipient, long: true),
            _Row(label: s.youSend, value: ui.formatZat(r.zat), valueKey: ZeconnectKeys.swapZat, strong: true),
          ]),
        ),
      ],
      proposal: [
        if (p != null) ...[
          Card(
            child: Column(children: [
              _Row(label: s.provider, value: p.providerName ?? p.deposit.provider, valueKey: ZeconnectKeys.swapProvider),
              _SwapAsset(name: p.assetName, id: r.asset, strings: s),
              _Row(label: s.recipientReceives, value: p.quotedReceive, valueKey: ZeconnectKeys.swapQuoted),
              if (r.owed.isNotEmpty) _Row(label: s.owedSays(appName), value: r.owed, valueKey: ZeconnectKeys.swapOwed),
              _Row(label: s.depositAddress, value: p.deposit.depositAddress, valueKey: ZeconnectKeys.swapDeposit, long: true),
              if (p.refundAddress case final refund?) _Row(label: s.refundsGoTo, value: refund, long: true),
              const Divider(height: 1),
              _Row(label: s.networkFee, value: ui.formatZat(p.feeZat), valueKey: ZeconnectKeys.swapFee),
              _Row(label: s.total, value: ui.formatZat(p.totalZat), valueKey: ZeconnectKeys.swapTotal, strong: true),
            ]),
          ),
          const SizedBox(height: 8),
          _Notice(text: s.swapIsPublic, key: ZeconnectKeys.swapPublic),
        ] else if (cannot case final why?)
          _Notice(text: s.cannotSwap(walletName, why), key: ZeconnectKeys.swapCannot, error: true),
      ],
      working: s.gettingQuote,
      approveKey: ZeconnectKeys.swapApprove,
      notBuiltKey: ZeconnectKeys.swapNotBuilt,
      declineKey: ZeconnectKeys.swapDecline,
    );
  }
}

/// One payee: the amount, then who is paid. The label is the app's name
/// for the payee and is not verified: shown above the address, never
/// instead of it. The address is shortened, the whole of it one tap away.
class _Payee extends StatefulWidget {
  const _Payee({required this.index, required this.payment, required this.appName, required this.ui});
  final int index;
  final CheckedPayment payment;
  final String appName;
  final ZeconnectWalletUi ui;

  @override
  State<_Payee> createState() => _PayeeState();
}

class _PayeeState extends State<_Payee> {
  bool _full = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    final s = widget.ui.strings;
    final p = widget.payment;
    final a = p.address;
    final short = a.length <= 24 ? a : '${a.substring(0, 12)}…${a.substring(a.length - 12)}';
    return Card(
      key: ZeconnectKeys.payee(widget.index),
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(s.amount, style: t.textTheme.labelMedium),
            Text(widget.ui.formatZat(p.amountZat),
                key: ZeconnectKeys.payeeAmount(widget.index), style: t.textTheme.titleLarge),
            const SizedBox(height: 8),
            Text(s.to, style: t.textTheme.labelMedium),
            if (p.label case final label?) ...[
              Text(label, key: ZeconnectKeys.payeeLabel(widget.index), style: t.textTheme.titleMedium),
              Text(s.namedBy(widget.appName), style: t.textTheme.bodySmall),
            ],
            SelectableText(_full ? a : short, key: ZeconnectKeys.payeeAddress(widget.index), style: t.textTheme.bodyMedium),
            Align(
              alignment: AlignmentDirectional.centerStart,
              child: TextButton(
                key: ZeconnectKeys.fullAddress(widget.index),
                onPressed: () => setState(() => _full = !_full),
                child: Text(_full ? s.showShortAddress : s.showFullAddress),
              ),
            ),
            if (p.transparent) ...[
              _Notice(text: s.payeeIsPublic, key: ZeconnectKeys.payeePublic(widget.index)),
              const SizedBox(height: 8),
            ],
            if (p.memo case final memo?) ...[
              Text(s.memo, style: t.textTheme.labelMedium),
              SelectableText(memo, key: ZeconnectKeys.payeeMemo(widget.index), style: t.textTheme.bodyMedium),
              const SizedBox(height: 8),
            ],
            if (p.message case final message?) ...[
              Text(s.messageFrom(widget.appName), style: t.textTheme.labelMedium),
              SelectableText(message, key: ZeconnectKeys.payeeMessage(widget.index), style: t.textTheme.bodyMedium),
              const SizedBox(height: 8),
            ],
          ],
        ),
      ),
    );
  }
}

/// The asset paid: the wallet's own name for it (SWAP §2 rule 6), with the
/// CAIP-19 id the app sent one tap away.
class _SwapAsset extends StatefulWidget {
  const _SwapAsset({required this.name, required this.id, required this.strings});
  final String name;
  final String id;
  final ZeconnectStrings strings;

  @override
  State<_SwapAsset> createState() => _SwapAssetState();
}

class _SwapAssetState extends State<_SwapAsset> {
  bool _id = false;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final s = widget.strings;
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 0),
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(s.paidIn, style: t.bodyMedium),
          const SizedBox(width: 16),
          Expanded(
            child: SelectableText(widget.name,
                key: ZeconnectKeys.swapAssetName, style: t.bodyLarge, textAlign: TextAlign.end),
          ),
        ]),
        if (_id) SelectableText(widget.id, key: ZeconnectKeys.swapAsset, style: t.bodySmall),
        Align(
          alignment: AlignmentDirectional.centerEnd,
          child: TextButton(
            key: ZeconnectKeys.swapTokenId,
            onPressed: () => setState(() => _id = !_id),
            child: Text(_id ? s.hideTokenId : s.showTokenId),
          ),
        ),
      ]),
    );
  }
}

/// A label and its value; [long] values wrap below the label.
class _Row extends StatelessWidget {
  const _Row({required this.label, required this.value, this.valueKey, this.strong = false, this.long = false});
  final String label;
  final String value;
  final Key? valueKey;
  final bool strong;
  final bool long;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final v = strong ? t.titleMedium : t.bodyLarge;
    final text = SelectableText(value, key: valueKey, style: v, textAlign: long ? TextAlign.start : TextAlign.end);
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
      child: long
          ? Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              Text(label, style: t.labelMedium),
              const SizedBox(height: 2),
              text,
            ])
          : Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              // The app's name is in some labels: it wraps, and leaves the
              // value its half.
              Flexible(child: Text(label, style: t.bodyMedium)),
              const SizedBox(width: 16),
              Expanded(child: text),
            ]),
    );
  }
}

/// The §6.2.1 request code, for the person to match against the app's.
class _RequestCode extends StatelessWidget {
  const _RequestCode({required this.code, required this.hint, required this.label});
  final String code;
  final String hint;
  final String label;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    return Column(children: [
      Text(label, style: t.textTheme.labelMedium),
      Text(code,
          key: ZeconnectKeys.requestCode,
          style: t.textTheme.headlineSmall?.copyWith(color: t.colorScheme.primary, letterSpacing: 4)),
      Text(hint, textAlign: TextAlign.center, style: t.textTheme.bodySmall),
    ]);
  }
}

class _Notice extends StatelessWidget {
  const _Notice({super.key, required this.text, this.error = false});
  final String text;
  final bool error;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    return Card(
      color: error ? t.colorScheme.errorContainer : t.colorScheme.surfaceContainerHighest,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Text(text,
            style: t.textTheme.bodyMedium?.copyWith(
                color: error ? t.colorScheme.onErrorContainer : t.colorScheme.onSurfaceVariant)),
      ),
    );
  }
}

/// The request ended while the review was open; nothing was sent.
class _Ended extends StatelessWidget {
  const _Ended({required this.strings, required this.body});
  final ZeconnectStrings strings;
  final String body;

  @override
  Widget build(BuildContext context) => _StatusScaffold(
        icon: Icons.link_off,
        title: strings.notSentTitle,
        body: body,
        bodyKey: ZeconnectKeys.requestGone,
        done: strings.done,
      );
}

/// Sending, then the answer the app was given ([answer] null while sending).
class _AnswerStatus extends StatelessWidget {
  const _AnswerStatus({required this.answer, required this.answerKey, required this.strings});
  final Answer? answer;
  final Key answerKey;
  final ZeconnectStrings strings;

  @override
  Widget build(BuildContext context) {
    final s = strings;
    final (icon, title, body) = switch (answer) {
      null => (null, s.sendingTitle, s.sendingBody),
      Broadcast(:final txid) => (Icons.check_circle_outline, s.sentTitle, s.sentBody(hexOf(txid))),
      BuiltUnsent(:final txid, :final reason) => (
          Icons.schedule,
          s.builtUnsentTitle,
          s.builtUnsentBody(txid == null ? null : hexOf(txid), reason),
        ),
      NotBuilt(:final reason) => (Icons.error_outline, s.notSentTitle, s.notSentBody(reason)),
      Declined() => (Icons.block, s.declinedTitle, s.declinedBody),
    };
    return _StatusScaffold(
      icon: icon,
      title: title,
      body: body,
      bodyKey: answer == null ? null : answerKey,
      done: answer == null ? null : s.done,
    );
  }
}

class _StatusScaffold extends StatelessWidget {
  const _StatusScaffold({required this.icon, required this.title, required this.body, this.bodyKey, this.done});

  /// A progress indicator when null.
  final IconData? icon;
  final String title;
  final String body;
  final Key? bodyKey;

  /// The Done label; no button while null (sending).
  final String? done;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    return Scaffold(
      appBar: AppBar(automaticallyImplyLeading: done != null),
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(24),
            child: Column(mainAxisSize: MainAxisSize.min, children: [
              if (icon case final i?)
                Icon(i, size: 56, color: t.colorScheme.primary)
              else
                const CircularProgressIndicator(),
              const SizedBox(height: 16),
              Text(title, key: ZeconnectKeys.statusTitle, style: t.textTheme.headlineSmall, textAlign: TextAlign.center),
              const SizedBox(height: 8),
              SelectableText(body, key: bodyKey, style: t.textTheme.bodyMedium, textAlign: TextAlign.center),
              if (done case final d?) ...[
                const SizedBox(height: 24),
                FilledButton(
                  key: ZeconnectKeys.done,
                  onPressed: () => Navigator.of(context).maybePop(),
                  child: Text(d),
                ),
              ],
            ]),
          ),
        ),
      ),
    );
  }
}

/// The CAIP-10 [recipient] as the wallet pays it, `%XX` escapes decoded
/// (SWAP §2 rule 3), when every decoded character is printable ASCII; else
/// as written, so no decoded character can change how the line reads.
String shownRecipient(String recipient) {
  try {
    final decoded = Uri.decodeComponent(recipient);
    return decoded.codeUnits.every((c) => c >= 0x21 && c <= 0x7E) ? decoded : recipient;
  } on ArgumentError {
    return recipient;
  } on FormatException {
    return recipient;
  }
}
