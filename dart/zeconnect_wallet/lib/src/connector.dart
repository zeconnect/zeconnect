/// Wallet side of zeconnect: pair with an app, receive its payment requests,
/// answer them, and answer its status queries from the wallet's own state.
/// The wallet keeps its own send logic; nothing here builds, proves, signs
/// or broadcasts a transaction.
library;

import 'dart:async';
import 'dart:math' show min;

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import 'ffi/zeconnect_ffi.dart' hide wakeText;
import 'handoff.dart' show ConcurrentOffers, wakeText;
import 'mailbox.dart';
import 'state.dart';

enum WalletPhase {
  /// No pairing and no session.
  idle,

  /// An offer was read; messages 0, 1 and 2 are being exchanged.
  handshaking,

  /// The handshake completed; the person compares [WalletConnector.confirmationCode]
  /// with the app's and confirms or rejects. Nothing is persisted yet.
  confirming,

  /// A confirmed session, persisted in the store.
  paired,
}

/// The result of every asynchronous action.
sealed class Outcome<T> {
  const Outcome();
}

/// The action completed.
final class Done<T> extends Outcome<T> {
  const Done(this.value);
  final T value;
}

/// The action was refused and repeating it unchanged will not help: a
/// protocol refusal from the core ([ConnectErrorException]), a call in the
/// wrong phase ([StateError]), or a store that failed to read or write.
final class Refused<T> extends Outcome<T> {
  const Refused(this.cause);
  final Object cause;
}

/// The mailbox could not be reached. Nothing is lost: frames to send are in
/// the persisted outbox and the next [WalletConnector.poll] continues.
final class Deferred<T> extends Outcome<T> {
  const Deferred(this.cause);
  final MailboxException cause;
}

/// The wallet's answer to one request (§6.3). The app records only
/// [Broadcast] as sent and asks again only after [Declined] or [NotBuilt].
sealed class Answer {
  const Answer();
}

/// The wallet broadcast the transaction paying every payee of the request.
final class Broadcast extends Answer {
  const Broadcast(this.txid);

  /// 32 bytes; the core refuses any other length and an all-zero txid.
  final Uint8List txid;
}

/// The person declined on the approval screen. Nothing was built.
final class Declined extends Answer {
  const Declined([this.reason = '']);
  final String reason;
}

/// Refused before any transaction was built (for example, insufficient
/// funds). Only when no signed transaction for the request exists.
final class NotBuilt extends Answer {
  const NotBuilt(this.reason);
  final String reason;
}

/// A transaction was built and signed and is not known to have reached the
/// network: the broadcast failed, timed out, or its outcome is unknown. It
/// may still land. Any failure after signing is this answer, never
/// [NotBuilt].
final class BuiltUnsent extends Answer {
  const BuiltUnsent({this.txid, this.reason = ''});

  /// The built transaction's 32-byte id when the wallet knows it; null
  /// sends 32 zero bytes.
  final Uint8List? txid;
  final String reason;
}

/// Where a swap's deposit went (SWAP §2), sent with a [Broadcast] or
/// [BuiltUnsent] answer to a swap payment request. Printable ASCII; the
/// core refuses anything else.
final class SwapDeposit {
  const SwapDeposit({
    required this.provider,
    required this.depositAddress,
    this.depositMemo = '',
    this.reference = '',
  });

  /// The provider's name, 1..=64 bytes.
  final String provider;

  /// The provider's deposit address the ZEC went to, 1..=128 bytes.
  final String depositAddress;

  /// The memo the deposit carried, or empty.
  final String depositMemo;

  /// The provider's id for the swap, or empty when the deposit address is it.
  final String reference;
}

/// What the wallet's own record says became of a request (§6.4), as a
/// [RequestStatusHandler] returns it.
///
/// [txid] is 32 bytes in explorer byte order (§6.3): required for
/// broadcast, mined and expired; the built id or null for builtUnsent;
/// null otherwise. [height] is the block height, for mined only.
final class RequestReport {
  const RequestReport(this.state, {this.txid, this.height = 0});

  /// The answer of a wallet that cannot tell: built, not sent, no txid.
  const RequestReport.inDoubt()
      : state = RequestState.builtUnsent,
        txid = null,
        height = 0;

  final RequestState state;
  final Uint8List? txid;
  final int height;
}

/// Where one transaction stands in the wallet's history (§6.5), as a
/// [TxStatusHandler] returns it.
///
/// [height] is the block height, for mined only. [receivedZat] is what the
/// transaction added to the account this session uses: its balance change
/// when above zero, else 0; always 0 for absent and unread.
final class TxReport {
  const TxReport(this.state, {this.height = 0, this.receivedZat = 0});

  /// The answer of a wallet that could not read its history for this txid.
  static const unread = TxReport(TxState.unread);

  final TxState state;
  final int height;
  final int receivedZat;
}

/// Answers "what became of request [requestId]" from the wallet's own
/// record. Throwing answers [RequestReport.inDoubt].
typedef RequestStatusHandler = Future<RequestReport> Function(Uint8List requestId);

/// Answers a request restored from the store that the core's rules now
/// refuse, and which is therefore never offered in [WalletConnector.requests]:
/// what the wallet's record says it answered or signed, or [NotBuilt] when
/// the wallet knows it signed nothing for [requestId]. Throwing, or an answer
/// the core refuses, is sent as [BuiltUnsent] with no txid (§6.3, in doubt).
typedef RefusedRequestHandler = Future<Answer> Function(Uint8List requestId);

/// Answers, for each of [txids] (explorer byte order) and in that order,
/// where it stands in the wallet's history. Throwing, or returning a list
/// of another length, answers [TxReport.unread] for every txid.
typedef TxStatusHandler = Future<List<TxReport>> Function(List<Uint8List> txids);

/// The reason sent with a restored request that is answered not built because
/// the core's rules refuse one of its payees.
const refusedPayeeReason = 'The wallet can no longer pay an address in this request.';

/// The reason sent for a restored swap request the core's rules now refuse.
const refusedSwapReason = 'The wallet can no longer make this swap.';

/// Module bits of ACCESS §2.1.
abstract final class AccessModule {
  /// The session's own address, a Unified Address with an Orchard receiver
  /// (ACCESS §4).
  static const address = 1 << 0;

  /// Signing in to an origin with a key of its own (ACCESS §5).
  static const signIn = 1 << 1;

  /// Transactions of this session's address and requests (ACCESS §6).
  static const appHistory = 1 << 2;

  /// Every transaction of the account from a chosen time (ACCESS §7).
  static const fullHistory = 1 << 4;

  /// Every module this package carries.
  static const known = address | signIn | appHistory | fullHistory;
}

/// What a [HistoryHandler] is asked for (ACCESS §6, §7).
final class HistoryScope {
  const HistoryScope({required this.cursor, required this.full, required this.since});

  /// 0 for the newest page; otherwise a [HistoryPage.next] this wallet gave.
  final int cursor;

  /// Under `fullHistory`: every transaction of the account. Otherwise only
  /// those that paid the session's address and those built for its
  /// payment requests, with amounts as ACCESS §6 says.
  final bool full;

  /// Unix seconds; no entry before it. The grant's under `fullHistory`,
  /// the pairing time otherwise.
  final int since;
}

/// One page of history, newest first by time (equal times allowed): at
/// most 60 entries, none before [HistoryScope.since], no txid twice.
final class HistoryPage {
  const HistoryPage(this.entries, {this.next = 0});
  final List<HistoryEntry> entries;

  /// Cursor of the following page; 0 when there is none.
  final int next;
}

/// The session's own address (ACCESS §4): a Unified Address with an Orchard
/// receiver and no transparent one, for the session's network,
/// given to no other session. Asked once per session; the answer is kept
/// and given to every later AddressQuery of the session, and asked for again
/// only when the core refuses the one kept. Throwing leaves the query
/// unanswered and is asked again at the next query.
typedef SessionAddressHandler = Future<String> Function();

/// Answers a page of history (ACCESS §6, §7). Throwing, or a page the core
/// refuses, answers unread.
typedef HistoryHandler = Future<HistoryPage> Function(HistoryScope scope);

enum SessionEnd { byApp, byWallet }

/// The wake to deliver to the app once message 1 is stored, in a pairing of
/// §2.2 ([WalletConnector.wake]). On iOS open [link] only as a Universal
/// Link; on Android send [text] in the extra `zeconnect.extra.RETURN` of an
/// explicit intent with action `zeconnect.action.RETURN` to the launching
/// package. When it cannot be delivered, call [WalletConnector.reject].
final class HandoffWake {
  const HandoffWake(this.link);

  /// The app's return link from message 0, `#`, and [text].
  final String link;
  String get text => wakeText;
}

class WalletConnector extends ChangeNotifier {
  WalletConnector({
    required this.wallet,
    required this.store,
    http.Client? httpClient,
    String? ohttpRelay,
    int Function()? clock,
    this.pollEvery = const Duration(seconds: 2),
    this.handshakeTimeout = const Duration(seconds: 300),
    this.approveTimeout = const Duration(seconds: 120),
    this.requestStatus,
    this.txStatus,
    this.refusedRequest,
    this.accessModules = 0,
    this.sessionAddress,
    this.history,
    @visibleForTesting Mailbox Function(MailboxRoute route, http.Client client)? mailboxFactory,
  })  : _http = httpClient ?? http.Client(),
        _newMailbox = mailboxFactory ??
            ((route, client) => Mailbox(route, client: client, ohttpRelay: ohttpRelay)),
        _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch ~/ 1000) {
    if (ohttpRelay != null) checkOwnRelay(ohttpRelay);
    if (wallet.queries && (requestStatus == null || txStatus == null)) {
      throw ArgumentError('a wallet that declares queries answers them: pass requestStatus and txStatus');
    }
    if (accessModules & ~AccessModule.known != 0) {
      throw ArgumentError.value(accessModules, 'accessModules', 'names a module this package does not carry');
    }
    if (accessModules != 0 && !wallet.access) {
      throw ArgumentError.value(accessModules, 'accessModules', 'needs a hello that declares access');
    }
    const history = AccessModule.appHistory | AccessModule.fullHistory;
    for (final (bit, handler, name) in [
      (AccessModule.address, sessionAddress, 'sessionAddress'),
      (history, this.history, 'history'),
    ]) {
      if (accessModules & bit != 0 && handler == null) {
        throw ArgumentError('a wallet that supports this module answers it: pass $name');
      }
    }
  }

  /// What this wallet declares at pairing (§6.1).
  final WalletHello wallet;

  /// Answers RequestStatusQuery (§6.4); required when [wallet] declares
  /// `queries`.
  final RequestStatusHandler? requestStatus;

  /// Answers TxStatusQuery (§6.5); required when [wallet] declares
  /// `queries`.
  final TxStatusHandler? txStatus;

  /// Answers a restored request the core's rules now refuse. Without it the
  /// answer is [requestStatus]'s, where a request it reports unknown is in
  /// doubt; without either it is in doubt.
  final RefusedRequestHandler? refusedRequest;

  /// The modules of ACCESS §2.1 this wallet offers ([AccessModule] bits);
  /// nonzero only with a hello that declares `access`. Each needs its
  /// handler: [sessionAddress] for address, [history] for appHistory and
  /// fullHistory. signIn is answered by the person ([answerSignIn]).
  final int accessModules;

  /// Answers AddressQuery (ACCESS §4).
  final SessionAddressHandler? sessionAddress;

  /// Answers HistoryQuery (ACCESS §6, §7).
  final HistoryHandler? history;
  final WalletStore store;

  /// Time between the timer's polls ([start]) while an answer is likely: a
  /// pairing under way, a frame waiting to be sent, and the [activeFor]
  /// seconds after activity. At other times polls are [idlePollEvery] apart.
  final Duration pollEvery;

  /// How long after reading an offer the wallet waits for message 2, at
  /// most: the handshake also ends at the offer's own expiry (§2), which is
  /// at most 300 s after the offer was made.
  final Duration handshakeTimeout;

  /// How long after reading a handed-over offer the person has to approve
  /// a pairing of §2.2 ([handoff]), and never past the offer's expiry, by
  /// which the app has dropped the pairing; [approveBy] is the deadline.
  final Duration approveTimeout;

  final http.Client _http;
  final Mailbox Function(MailboxRoute route, http.Client client) _newMailbox;
  final int Function() _clock;
  final Map<String, Mailbox> _mailboxes = {};

  /// Clock time of the last poll over every id the session can still open,
  /// null until this run's first session poll.
  int? _lastWidePoll;

  /// Clock time of the last poll over [shortPollWindow] or more ids that
  /// read all it had to, null until this run's first.
  int? _lastShortPoll;

  /// Clock time of the last activity: a frame sent or received, a pairing
  /// confirmed, [start] or [onForeground].
  int? _lastActive;

  WalletPhase phase = WalletPhase.idle;

  /// The app name the offer carries. Not authenticated: show it as the
  /// offer's claim until [app] is known.
  String? offerAppName;

  /// The app's hello from message 2 (handshake-authenticated).
  AppHello? app;

  /// Shown during [WalletPhase.confirming]; the app shows the same code.
  /// Not shown when [handoff] is set: the app shows none.
  String? confirmationCode;

  /// Set during [WalletPhase.confirming] when the pairing is one of §2.2:
  /// the wallet shows the app's name and the return target
  /// ([AppHello.returnLink]'s host on iOS, the launching package's label
  /// on Android) instead of a code, and [confirm] returns the
  /// [HandoffReturn] to deliver.
  bool handoff = false;

  /// Whether the pairing being made came by §2.1 (an intent or a Universal
  /// Link), for the refusal of concurrent offers (§2.2).
  bool _handedOver = false;

  int _approveBy = 0;

  /// Unix seconds by which a pairing of §2.2 must be approved ([confirm]);
  /// null unless [handoff] is set. Show the time left on the Approve
  /// button ([approveSecondsLeft]); past it [confirm] is refused and [poll]
  /// drops the pairing.
  int? get approveBy => handoff ? _approveBy : null;

  /// Seconds left until [approveBy], never below 0; null unless [handoff].
  int? get approveSecondsLeft {
    if (!handoff) return null;
    final left = _approveBy - _clock();
    return left < 0 ? 0 : left;
  }

  /// The last refusal or mailbox failure, for display.
  Object? lastError;

  /// How the last session ended, if it did.
  SessionEnd? ended;

  /// Set once message 1 of a pairing of §2.2 is stored: the app now takes
  /// its turn. Deliver it with [takeWake]; until then and after it, the
  /// handshake reads the mailbox again only on [onForeground].
  HandoffWake? wake;
  bool _wakeIssued = false;
  bool _parked = false;

  WalletPairing? _pairing;
  ScannedOffer? _scanned;
  Outgoing? _msg1;
  bool _msg1Sent = false;
  int _deadline = 0;
  Session? _unconfirmed;

  Session? _session;
  String? _relay;

  /// Mailbox routes (directory, Oblivious HTTP relay, key hash) by
  /// directory URL, from the offers read (CONNECT §2, §3.1). A frame still
  /// to send or delete keeps its route after its pairing or session ends.
  final Map<String, MailboxRoute> _routes = {};
  final List<StoredFrame> _inbox = [];
  final List<StoredFrame> _outbox = [];

  /// Outbox frames held by a completed save. Only these are sent: a frame
  /// sent before the session that sealed it is saved would, after a crash,
  /// have its message key and mailbox id used again by the restored state.
  final Set<StoredFrame> _durable = Set.identity();
  final List<IncomingRequest> _requests = [];

  /// Restored requests with a payee the core's rules refuse: never offered,
  /// answered by the next [poll] ([refusedRequest]).
  final List<IncomingRequest> _refused = [];
  final List<IncomingSwapRequest> _swapRequests = [];

  /// Ids of refused swap requests whose record was read since [open] and
  /// shows no answer the next [poll] can give without a deposit.
  final Set<String> _swapsForHost = {};
  final List<IncomingAccessRequest> _accessRequests = [];

  /// Restored AccessRequests naming no module this wallet offers and the
  /// session lacks: nothing to show, answered by the next [poll].
  final List<IncomingAccessRequest> _emptyAccessRequests = [];
  final List<IncomingSignIn> _signIns = [];
  String? _sessionAddress;
  int? _pairedAt;
  final List<MailboxRef> _deletes = [];

  /// Those of [_deletes] that belong to the pairing under way. They are
  /// retried from memory and saved only once [confirm] stores the pairing.
  final Set<MailboxRef> _handshakeDeletes = Set.identity();
  MailboxException? _deleteFailure;
  Uint8List? _saved;

  /// The next timer poll, and the delay it was set with; [_running] from
  /// [start] to [stop].
  Timer? _timer;
  Duration _timerDelay = Duration.zero;
  bool _running = false;
  bool _disposed = false;

  /// Set once [open] has read the store; every other action refuses until
  /// then, so nothing overwrites a stored session it has not loaded.
  bool _opened = false;
  Future<void> _tail = Future.value();

  /// Requests waiting for the person's decision, oldest first.
  List<IncomingRequest> get requests => List.unmodifiable(_requests);

  /// Swap payment requests waiting for the person's decision, oldest first
  /// (SWAP §2). Only arrive when [wallet] declares `swaps`. One with
  /// [IncomingSwapRequest.refused] set is not for the person to approve.
  List<IncomingSwapRequest> get swapRequests => List.unmodifiable(_swapRequests);

  /// AccessRequests waiting for the person, oldest first (ACCESS §2.2). Show
  /// one screen per request listing each module of [IncomingAccessRequest.modules]
  /// that is in [accessModules] and not in [grantedModules], each with its own
  /// choice and none preselected; answer with [grantAccess].
  List<IncomingAccessRequest> get accessRequests => List.unmodifiable(_accessRequests);

  /// SignInRequests waiting for the person, oldest first (ACCESS §5); answer
  /// with [answerSignIn].
  List<IncomingSignIn> get signInRequests => List.unmodifiable(_signIns);

  /// Modules the session holds (ACCESS §2.1); 0 without a session.
  int get grantedModules => _session?.info().granted ?? 0;

  /// The `since` of the session's `fullHistory` grant; 0 when not granted.
  int get fullHistorySince => _session?.info().fullHistorySince ?? 0;

  /// The session pairs an app that asks for no payments (ACCESS §3).
  bool get viewOnly => _session?.info().viewOnly ?? false;

  /// Frames sealed and not yet stored at the mailbox.
  int get outboxLength => _outbox.length;

  /// Frames held here whose mailbox copy is not yet deleted.
  int get pendingDeletes => _deletes.length;

  /// Current session epoch; null without a session.
  int? get epoch => _session?.info().epoch;

  /// The request code (§6.2.1) of a request in [requests]: four characters
  /// the app shows for the same request. Show it on the approval screen so
  /// the person can match the two screens. It does not vouch for the
  /// payees; the session already does. Throws [StateError] without a
  /// session, and [ConnectErrorException] when the core refuses (a session
  /// restored from state written before request codes existed).
  String requestCode(Uint8List requestId) {
    final s = _session;
    if (s == null) throw StateError('no session');
    return s.requestCode(RequestId(requestId: requestId)).code;
  }

  /// The mailbox client for [relay], over the route an offer gave it: a
  /// later offer naming the same relay with another Oblivious HTTP relay or
  /// key hash gets a new client. Throws [StateError] for a relay no offer
  /// named.
  Mailbox _mailbox(String relay) {
    final route = _routes[relay];
    if (route == null) throw StateError('no Oblivious HTTP route for $relay');
    final held = _mailboxes[relay];
    if (held != null && _sameRoute(held.route, route)) return held;
    return _mailboxes[relay] = _newMailbox(route, _http);
  }

  static bool _sameRoute(MailboxRoute a, MailboxRoute b) =>
      a.relay == b.relay &&
      a.ohttpRelay == b.ohttpRelay &&
      a.keysHash.length == b.keysHash.length &&
      Iterable<int>.generate(a.keysHash.length).every((i) => a.keysHash[i] == b.keysHash[i]);

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  /// Actions other than [poll] asked for and not yet started.
  int _waiting = 0;

  /// Runs [f] after every earlier action has finished, and maps what it
  /// throws to an [Outcome].
  Future<Outcome<T>> _act<T>(Future<Outcome<T>> Function() f, {bool opening = false, bool polling = false}) {
    final c = Completer<Outcome<T>>();
    if (!polling) _waiting++;
    _tail = _tail.then((_) async {
      if (!polling) _waiting--;
      Outcome<T> o;
      try {
        if (_opened == opening) {
          throw StateError(opening ? 'already open' : 'open() has not succeeded');
        }
        o = await f();
      } on MailboxException catch (e) {
        lastError = e;
        o = Deferred(e);
      } on Object catch (e) {
        lastError = e;
        o = Refused(e);
      }
      _arm();
      _notify();
      c.complete(o);
    });
    return c.future;
  }

  // ------------------------------------------------------------ persistence

  Future<void> _save() async {
    final deletes = [
      for (final d in _deletes)
        if (!_handshakeDeletes.contains(d)) d,
    ];
    final st = WalletState(
      relay: _session == null ? null : _relay,
      routes: [
        for (final r in {
          if (_session != null && _relay != null) _relay!,
          for (final f in _inbox) f.relay,
          for (final f in _outbox) f.relay,
          for (final d in deletes) d.relay,
        })
          if (_routes[r] != null) _routes[r]!,
      ],
      session: _session?.toBytes().bytes,
      inbox: _inbox,
      outbox: _outbox,
      requests: [..._refused, ..._requests],
      swapRequests: _swapRequests,
      deletes: deletes,
      accessRequests: [..._emptyAccessRequests, ..._accessRequests],
      signIns: _signIns,
      sessionAddress: _session == null ? null : _sessionAddress,
      pairedAt: _session == null ? null : _pairedAt,
    );
    if (st.isEmpty) {
      if (_saved != null) {
        await store.delete();
        _saved = null;
      }
      return;
    }
    final b = st.encode();
    if (_saved == null || !listEquals(b, _saved)) {
      await store.write(b);
      _saved = b;
    }
    _durable.addAll(_outbox);
  }

  /// Restores the persisted state. A saved request is offered again only when
  /// it meets the core's rules now; any other is answered by the next [poll].
  /// Call once, before any other action. When
  /// it is refused (the store failed, or holds a blob this version cannot
  /// read) every other action stays refused and the store is left as it is.
  Future<Outcome<void>> open() => _act(opening: true, () async {
        final b = await store.read();
        if (b == null) {
          _opened = true;
          return const Done(null);
        }
        // Everything is decoded before anything is adopted: a blob this
        // version cannot read is refused and left in the store untouched.
        final st = WalletState.decode(b);
        final bytes = st.session;
        Session? s;
        final routes = {for (final r in st.routes) r.relay: r};
        if (bytes != null && st.relay != null && routes.containsKey(st.relay)) {
          s = Session.fromBytes(SessionBytes(bytes: bytes));
          final info = s.info();
          if (info.revoked || info.role != Role.wallet) {
            s.close();
            s = null;
          } else {
            app = info.app;
          }
        }
        _opened = true;
        _saved = b;
        _routes.addAll(routes);
        // A frame whose offer named no Oblivious HTTP route (state written
        // before routes) cannot be sent or deleted, and is dropped.
        final outbox = st.outbox.where((f) => routes.containsKey(f.relay)).toList();
        _outbox.addAll(outbox);
        _durable.addAll(outbox);
        _deletes.addAll(st.deletes.where((d) => routes.containsKey(d.relay)));
        if (s != null) {
          _session = s;
          _relay = st.relay;
          _inbox.addAll(st.inbox);
          final info = s.info();
          for (final r in st.requests) {
            (_payable(r, info.wallet) ? _requests : _refused).add(r);
          }
          for (final r in st.swapRequests) {
            _swapRequests.add(IncomingSwapRequest(r.requestId, r.payment, refused: !_swappable(r, info.app)));
          }
          for (final r in st.accessRequests) {
            (_asksForSomething(r.modules, info.granted) ? _accessRequests : _emptyAccessRequests).add(r);
          }
          _signIns.addAll(st.signIns);
          _sessionAddress = st.sessionAddress;
          _pairedAt = st.pairedAt;
          phase = WalletPhase.paired;
        }
        return const Done(null);
      });

  /// Whether the core accepts every payee of [r] for the wallet declared at
  /// pairing (§6.2 rules 1, 2 and 7).
  static bool _payable(IncomingRequest r, WalletHello declared) {
    try {
      for (final p in r.payments) {
        checkPayee(p.address, declared.network, declared.nu63);
      }
      return true;
    } on ConnectErrorException {
      return false;
    }
  }

  /// Whether the core accepts [r] under the limit [app] declared at pairing
  /// (SWAP §2 rules 2-4).
  static bool _swappable(IncomingSwapRequest r, AppHello app) {
    try {
      checkSwapPayment(r.payment, app.maxZat);
      return true;
    } on ConnectErrorException {
      return false;
    }
  }

  /// Whether an AccessRequest for [modules] has anything for the person to
  /// decide, given what the session was [granted] (ACCESS §2.2).
  bool _asksForSomething(int modules, int granted) => modules & accessModules & ~granted != 0;

  /// Queues the answers of restored requests that are not offered to the
  /// person: [_refused], [_emptyAccessRequests], and the refused swap
  /// requests the wallet's record says it declined or did not build. A
  /// refused swap request with any other record stays in [swapRequests]: a
  /// built deposit is answered with its address, which the host holds.
  Future<void> _answerRestored() async {
    final s = _session;
    if (s == null) return;
    while (_refused.isNotEmpty) {
      final id = _refused.first.requestId;
      final answer = await _refusedAnswer(id);
      if (_disposed) return;
      Outgoing? out;
      try {
        out = s.sendResult(_paymentResult(id, answer));
      } on ConnectErrorExceptionUnknownRequest catch (e) {
        lastError = e; // the session holds no such request: nothing to answer
      } on ConnectErrorException catch (e) {
        lastError = e;
        out = s.sendResult(_paymentResult(id, const BuiltUnsent()));
      }
      _refused.removeAt(0);
      if (out != null) _outbox.add(StoredFrame(_relay!, out.id, out.frame));
      await _save();
    }
    while (_emptyAccessRequests.isNotEmpty) {
      final r = _emptyAccessRequests.removeAt(0);
      _answerUnchanged(s, _relay!, r.requestId);
      await _save();
    }
    for (final r in _swapRequests.where((r) => r.refused).toList()) {
      if (!_swapsForHost.add(r.requestIdHex)) continue;
      final answer = await _refusedAnswer(r.requestId, refusedSwapReason);
      if (_disposed) return;
      if (answer is! Declined && answer is! NotBuilt) continue;
      Outgoing? out;
      try {
        out = s.sendSwapResult(_swapResult(r.requestId, answer, null));
      } on ConnectErrorExceptionUnknownRequest catch (e) {
        lastError = e; // the session holds no such request: nothing to answer
      } on ConnectErrorException catch (e) {
        lastError = e; // the handler's reason was refused
        out = s.sendSwapResult(_swapResult(r.requestId, const NotBuilt(refusedSwapReason), null));
      }
      _swapRequests.remove(r);
      if (out != null) _outbox.add(StoredFrame(_relay!, out.id, out.frame));
      await _save();
    }
  }

  Future<Answer> _refusedAnswer(Uint8List requestId, [String reason = refusedPayeeReason]) async {
    try {
      if (refusedRequest case final h?) return await h(requestId);
      final r = await requestStatus?.call(requestId);
      return switch (r?.state) {
        RequestState.declined => const Declined(),
        RequestState.notBuilt => NotBuilt(reason),
        RequestState.broadcast || RequestState.mined => Broadcast(r!.txid ?? Uint8List(32)),
        _ => BuiltUnsent(txid: r?.txid),
      };
    } on Object catch (e) {
      lastError = e;
      return const BuiltUnsent();
    }
  }

  // ------------------------------------------------------------- pairing

  /// Reads a scanned or linked `zeconnect1:` offer. The core refuses an
  /// expired or malformed offer. On success [offerAppName] is set and the
  /// handshake starts; [poll] carries it on until [phase] is
  /// [WalletPhase.confirming]. The value is the offer's app name.
  ///
  /// [handedOver]: the offer came by §2.1, from `offerFromIntentExtra` or
  /// `offerFromLink`. A second such offer while one is still unconfirmed
  /// is refused with [ConcurrentOffers], and the unconfirmed one is
  /// dropped with it (§2.2).
  ///
  /// [canReturn]: the wallet can return to the app that handed the offer
  /// over (§2.2): on iOS always, on Android only when
  /// `getLaunchedFromPackage()` is non-null. Only then does this pairing
  /// declare `handoffReturn`, and only when [wallet] declares it; otherwise
  /// the codes of §4.4 are compared. Requires [handedOver].
  Future<Outcome<String>> pairFromOfferText(String text, {bool handedOver = false, bool canReturn = false}) =>
      _act(() async {
        if (canReturn && !handedOver) {
          throw ArgumentError('canReturn applies only to an offer handed over (§2.1)');
        }
        // A handshake past its deadline is over, whether or not a poll
        // has noticed yet.
        if (phase == WalletPhase.handshaking && _clock() > _deadline) _endPairing();
        if (handedOver && _handedOver && (phase == WalletPhase.handshaking || phase == WalletPhase.confirming)) {
          await _dropForConcurrentOffer();
          throw const ConcurrentOffers();
        }
        if (phase != WalletPhase.idle) {
          throw StateError('a pairing or session is already active');
        }
        final hello = wallet.copyWith(handoffReturn: wallet.handoffReturn && canReturn);
        final p = WalletPairing.fromOfferText(text.trim(), _clock(), hello);
        final scanned = p.offer();
        _pairing = p;
        _scanned = scanned;
        _routes[scanned.route.relay] = scanned.route;
        _msg1 = null;
        _msg1Sent = false;
        wake = null;
        _wakeIssued = false;
        _parked = false;
        // The core refuses every frame after the offer's expiry (§2), so
        // the handshake ends there too, and a handed-over offer the app
        // has dropped no longer holds this wallet.
        _deadline = min(_clock() + handshakeTimeout.inSeconds, scanned.expiry);
        offerAppName = scanned.appName;
        app = null;
        confirmationCode = null;
        ended = null;
        lastError = null;
        handoff = false;
        _handedOver = handedOver;
        _approveBy = min(_clock() + approveTimeout.inSeconds, scanned.expiry);
        phase = WalletPhase.handshaking;
        _notify();
        await _stepHandshake();
        return Done(scanned.appName);
      });

  /// Whether [pairFromOfferText] would start a pairing now: no session, and
  /// no pairing under way but one past its handshake deadline.
  bool get takesOffer => phase == WalletPhase.idle || (phase == WalletPhase.handshaking && _clock() > _deadline);

  /// Two offers of §2.1 arrived together before either was read (§2.2): a
  /// handed-over pairing in progress is ended with them, as a second offer
  /// ends it in [pairFromOfferText]. Nothing else changes.
  Future<Outcome<void>> endHandedOverPairing() => _act(() async {
        if (_handedOver && (phase == WalletPhase.handshaking || phase == WalletPhase.confirming)) {
          await _dropForConcurrentOffer();
        }
        return const Done(null);
      });

  /// Drops the pairing awaiting confirmation with Revoke, as [reject] does;
  /// a mailbox failure leaves the Revoke in the outbox.
  Future<void> _dropUnapproved() async {
    final relay = _scanned!.route.relay;
    final out = _unconfirmed!.revoke();
    _endPairing();
    try {
      await _send(StoredFrame(relay, out.id, out.frame));
    } on MailboxException catch (e) {
      lastError = e;
    }
  }

  /// Ends the unconfirmed pairing for a second offer handed over (§2.2).
  /// After message 2 the app holds a session, so Revoke is sent as for
  /// [reject]; a mailbox failure leaves it in the outbox.
  Future<void> _dropForConcurrentOffer() async {
    if (phase == WalletPhase.handshaking) {
      _endPairing();
      return;
    }
    await _dropUnapproved();
  }

  /// Drops the pairing under way. Its handshake frames still to be deleted
  /// expire at the directory's retention bound (§3).
  void _endPairing() {
    _deletes.removeWhere(_handshakeDeletes.contains);
    _handshakeDeletes.clear();
    _pairing?.close();
    _unconfirmed?.close();
    _pairing = null;
    _scanned = null;
    _msg1 = null;
    _msg1Sent = false;
    _unconfirmed = null;
    offerAppName = null;
    app = null;
    confirmationCode = null;
    handoff = false;
    _handedOver = false;
    wake = null;
    _wakeIssued = false;
    _parked = false;
    phase = WalletPhase.idle;
  }

  /// Deletes a handshake frame the pairing refused, once: a DELETE sent again
  /// later could remove a good frame stored at the same id since.
  Future<void> _dropHandshakeFrame(Mailbox mb, Uint8List id) async {
    try {
      await mb.delete(id);
    } on MailboxException catch (e) {
      lastError = e;
    }
  }

  /// Deletes a handshake frame the pairing consumed. A DELETE that fails is
  /// retried by [poll] while the pairing lasts, and with the session after it.
  Future<void> _deleteConsumed(Mailbox mb, Uint8List id) async {
    final ref = MailboxRef(mb.route.relay, id);
    _deletes.add(ref);
    _handshakeDeletes.add(ref);
    try {
      await mb.delete(id);
    } on MailboxException catch (e) {
      lastError = e;
      return;
    }
    _deletes.remove(ref);
    _handshakeDeletes.remove(ref);
  }

  /// GET message 0, PUT message 1, then look for message 2. Message 1 is
  /// kept in memory until its PUT lands: it is not derived from message 0
  /// again, whose GET could be repeated.
  Future<void> _stepHandshake() async {
    final p = _pairing!;
    final sc = _scanned!;
    if (_clock() > _deadline) {
      _endPairing();
      throw const ConnectErrorExceptionExpired();
    }
    final mb = _mailbox(sc.route.relay);
    if (_msg1 == null) {
      final f0 = await mb.get(sc.msg0Id);
      if (f0 == null) return;
      try {
        _msg1 = p.onMsg0(Fetched(id: sc.msg0Id, frame: f0), _clock());
      } on ConnectErrorException {
        _endPairing();
        await _dropHandshakeFrame(mb, sc.msg0Id);
        rethrow;
      }
      await _deleteConsumed(mb, sc.msg0Id);
    }
    if (!_msg1Sent) {
      await mb.put(_msg1!.id, _msg1!.frame);
      _msg1Sent = true;
      _active();
    }
    // §2.2: once message 1 is stored the app takes its turn. The wallet
    // wakes it and reads nothing more until it is in front again.
    if (!_wakeIssued) {
      final link = p.wakeLink().link;
      if (link != null) {
        _wakeIssued = true;
        wake = HandoffWake(link);
        _parked = true;
        return;
      }
    }
    if (_parked) return;
    final f2 = await mb.get(sc.msg2Id);
    if (f2 == null) return;
    final WalletPaired paired;
    try {
      paired = p.onMsg2(Fetched(id: sc.msg2Id, frame: f2), _clock());
    } on ConnectErrorException catch (e) {
      // A frame that fails leaves the pairing waiting (core `on_msg2`).
      await _dropHandshakeFrame(mb, sc.msg2Id);
      lastError = e;
      return;
    }
    _unconfirmed = p.session();
    try {
      await _deleteConsumed(mb, sc.msg2Id);
    } finally {
      // Whatever the DELETE throws, the handshake is complete.
      // A pairing of §2.2 stays open: its return is taken from it only once
      // the person approves, in [confirm].
      if (!paired.handoff) {
        p.close();
        _pairing = null;
      }
      app = paired.app;
      confirmationCode = paired.confirmationCode;
      handoff = paired.handoff;
      phase = WalletPhase.confirming;
    }
  }

  /// The wake to open now, cleared once taken (§2.2). After opening it the
  /// wallet is no longer in front; it reads the mailbox again on
  /// [onForeground].
  HandoffWake? takeWake() {
    final w = wake;
    wake = null;
    return w;
  }

  /// The wallet is in front again: from a wake ([isWakeExtra],
  /// [isWakeLink]) or because the person switched to it. A pairing of §2.2
  /// waiting for message 2 reads it now; anything else polls as [poll]
  /// does, and the timer's polls are [pollEvery] apart for [activeFor]
  /// seconds. A wake carries nothing, so this is all it does.
  Future<Outcome<void>> onForeground() {
    _parked = false;
    _active();
    return poll();
  }

  /// The person saw the same code on both screens, or approved the app
  /// (§2.2). Persists the session. When [handoff] is set the value is the
  /// return to deliver: on iOS open [HandoffReturn.link] only as a
  /// Universal Link, on Android send [HandoffReturn.retText] in the extra
  /// `zeconnect.extra.RETURN` of an explicit intent to the launching
  /// package. When iOS opens no app, call [revoke]. Otherwise null.
  Future<Outcome<HandoffReturn?>> confirm() => _act(() async {
        if (phase != WalletPhase.confirming) throw StateError('nothing to confirm');
        if (handoff && _clock() > _approveBy) {
          await _dropUnapproved();
          throw const ConnectErrorExceptionExpired();
        }
        _session = _unconfirmed;
        _relay = _scanned!.route.relay;
        _pairedAt = _clock();
        _sessionAddress = null;
        final unsaved = _handshakeDeletes.toList();
        _handshakeDeletes.clear();
        try {
          await _save();
        } on Object {
          _handshakeDeletes.addAll(unsaved);
          _session = null;
          _relay = null;
          _pairedAt = null;
          rethrow;
        }
        final p = _pairing;
        final ret = handoff ? p!.approveHandoff() : null;
        p?.close();
        _pairing = null;
        _unconfirmed = null;
        _scanned = null;
        offerAppName = null;
        confirmationCode = null;
        handoff = false;
        _handedOver = false;
        phase = WalletPhase.paired;
        _active();
        return Done(ret);
      });

  /// The codes differ, or the person cancelled. During the handshake this
  /// drops the pairing; once codes are shown it also sends Revoke so the app
  /// forgets the session.
  Future<Outcome<void>> reject() => _act(() async {
        if (phase == WalletPhase.handshaking) {
          _endPairing();
          return const Done(null);
        }
        if (phase != WalletPhase.confirming) throw StateError('nothing to reject');
        final relay = _scanned!.route.relay;
        final out = _unconfirmed!.revoke();
        _endPairing();
        return _send(StoredFrame(relay, out.id, out.frame));
      });

  // ------------------------------------------------------------- session

  /// Persists [f] in the outbox, then sends the whole outbox in order.
  Future<Outcome<void>> _send(StoredFrame f) async {
    _outbox.add(f);
    await _save();
    await _flush();
    return const Done(null);
  }

  /// Sends the outbox in order. Frames no completed save holds are saved
  /// first; a save that fails sends nothing. A frame whose id other bytes
  /// hold ([MailboxException.idTaken]) is dropped, with [lastError] set, and
  /// the frames after it are sent: the app misses it as it misses a frame
  /// the directory lost, and asks what became of a request (§6.4).
  Future<void> _flush() async {
    if (_outbox.any((f) => !_durable.contains(f))) await _save();
    while (_outbox.isNotEmpty) {
      final f = _outbox.first;
      try {
        await _mailbox(f.relay).put(f.id, f.frame);
        _active();
      } on MailboxException catch (e) {
        if (!e.idTaken) rethrow;
        lastError = e;
      }
      _outbox.removeAt(0);
      await _save();
    }
  }

  /// Answers request [requestId] once. [Done]: the app can fetch the answer.
  /// [Deferred]: the answer is in the persisted outbox and [poll] retries it.
  Future<Outcome<void>> answer(Uint8List requestId, Answer answer) =>
      _act(() async {
        final s = _session;
        if (phase != WalletPhase.paired || s == null) throw StateError('no session');
        final key = hexOf(requestId);
        final i = _requests.indexWhere((r) => r.requestIdHex == key);
        if (i < 0) throw const ConnectErrorExceptionUnknownRequest();
        final out = s.sendResult(_paymentResult(requestId, answer));
        _requests.removeAt(i);
        return _send(StoredFrame(_relay!, out.id, out.frame));
      });

  static PaymentResult _paymentResult(Uint8List requestId, Answer answer) {
    final zero = Uint8List(32);
    return switch (answer) {
      Broadcast(:final txid) =>
        PaymentResult(requestId: requestId, status: ResultStatus.broadcast, txid: txid, reason: ''),
      Declined(:final reason) =>
        PaymentResult(requestId: requestId, status: ResultStatus.declined, txid: zero, reason: reason),
      NotBuilt(:final reason) =>
        PaymentResult(requestId: requestId, status: ResultStatus.notBuilt, txid: zero, reason: reason),
      BuiltUnsent(:final txid, :final reason) =>
        PaymentResult(requestId: requestId, status: ResultStatus.builtUnsent, txid: txid ?? zero, reason: reason),
    };
  }

  static SwapPaymentResult _swapResult(Uint8List requestId, Answer answer, SwapDeposit? deposit) {
    final r = _paymentResult(requestId, answer);
    return SwapPaymentResult(
      requestId: requestId,
      status: r.status,
      txid: r.txid,
      provider: deposit?.provider ?? '',
      depositAddress: deposit?.depositAddress ?? '',
      depositMemo: deposit?.depositMemo ?? '',
      reference: deposit?.reference ?? '',
      reason: r.reason,
    );
  }

  /// Answers swap payment request [requestId] once (SWAP §2). [deposit] is
  /// required with [Broadcast] and [BuiltUnsent], where a deposit was
  /// built, and refused with [Declined] and [NotBuilt].
  Future<Outcome<void>> answerSwap(Uint8List requestId, Answer answer, {SwapDeposit? deposit}) =>
      _act(() async {
        final s = _session;
        if (phase != WalletPhase.paired || s == null) throw StateError('no session');
        final key = hexOf(requestId);
        final i = _swapRequests.indexWhere((r) => r.requestIdHex == key);
        if (i < 0) throw const ConnectErrorExceptionUnknownRequest();
        final built = answer is Broadcast || answer is BuiltUnsent;
        if (built != (deposit != null)) {
          throw ArgumentError.value(deposit, 'deposit', built ? 'required for a built deposit' : 'only for a built deposit');
        }
        final out = s.sendSwapResult(_swapResult(requestId, answer, deposit));
        _swapRequests.removeAt(i);
        return _send(StoredFrame(_relay!, out.id, out.frame));
      });

  /// Answers AccessRequest [requestId] once (ACCESS §2.2) with the modules
  /// the person chose, [AccessModule] bits; 0 declines. Only modules the
  /// request asked for and [accessModules] holds are added to what the
  /// session already holds. [since], unix seconds, is the person's choice
  /// for `fullHistory` (ACCESS §7) and required when it is newly granted;
  /// while the session holds it, its `since` stays.
  Future<Outcome<void>> grantAccess(Uint8List requestId, int chosen, {int since = 0}) => _act(() async {
        final s = _session;
        if (phase != WalletPhase.paired || s == null) throw StateError('no session');
        final key = hexOf(requestId);
        final i = _accessRequests.indexWhere((r) => r.requestIdHex == key);
        if (i < 0) throw const ConnectErrorExceptionUnknownRequest();
        final info = s.info();
        final granted = info.granted | (chosen & _accessRequests[i].modules & accessModules);
        final full = granted & AccessModule.fullHistory != 0;
        final held = info.granted & AccessModule.fullHistory != 0;
        if (full && !held && since == 0) {
          throw ArgumentError.value(since, 'since', 'required when fullHistory is granted');
        }
        final Outgoing out;
        try {
          out = _grant(s, requestId, granted, !full ? 0 : (held ? info.fullHistorySince : since));
        } on ConnectErrorExceptionUnknownRequest {
          // The core forgot it (more requests arrived): never answerable.
          _accessRequests.removeAt(i);
          rethrow;
        }
        _accessRequests.removeAt(i);
        return _send(StoredFrame(_relay!, out.id, out.frame));
      });

  /// Withdraws [modules] from the session (ACCESS §2.3), from the wallet's
  /// settings. The session stays paired; withdrawing the session is
  /// [revoke]. Sign-ins waiting for the person are dropped with signIn.
  Future<Outcome<void>> withdrawAccess(int modules) => _act(() async {
        final s = _session;
        if (phase != WalletPhase.paired || s == null) throw StateError('no session');
        final info = s.info();
        final granted = info.granted & ~modules;
        final since = granted & AccessModule.fullHistory != 0 ? info.fullHistorySince : 0;
        final out = _grant(s, null, granted, since);
        if (granted & AccessModule.signIn == 0) _signIns.clear();
        return _send(StoredFrame(_relay!, out.id, out.frame));
      });

  /// Answers sign-in [queryId] once (ACCESS §5). With [approved], signs with
  /// the key of the request's origin for [account], derived from [seed],
  /// the wallet's 32..=252-byte seed; the core zeroes its copy, the caller
  /// owns this one. Refused with [ConnectErrorExceptionExpired] past the
  /// request's `expires`: answer it declined.
  Future<Outcome<void>> answerSignIn(Uint8List queryId, {required bool approved, Uint8List? seed, int account = 0}) =>
      _act(() async {
        final s = _session;
        if (phase != WalletPhase.paired || s == null) throw StateError('no session');
        final key = hexOf(queryId);
        final i = _signIns.indexWhere((r) => r.queryIdHex == key);
        if (i < 0) throw const ConnectErrorExceptionUnknownQuery();
        if (approved != (seed != null)) {
          throw ArgumentError.value(seed, 'seed', approved ? 'required to sign' : 'only to sign');
        }
        final Frames frames;
        try {
          frames = s.answerSignIn(SignInDecision(
              queryId: queryId, approved: approved, seed: seed ?? Uint8List(0), account: account, now: _clock()));
        } on ConnectErrorExceptionUnknownQuery {
          // The core forgot it (more than MAX_QUERIES opened): never answerable.
          _signIns.removeAt(i);
          rethrow;
        }
        _signIns.removeAt(i);
        for (final o in frames.frames) {
          _outbox.add(StoredFrame(_relay!, o.id, o.frame));
        }
        await _save();
        await _flush();
        return const Done(null);
      });

  /// Sends Revoke and deletes the session here (§5.4).
  Future<Outcome<void>> revoke() => _act(() async {
        final s = _session;
        if (phase != WalletPhase.paired || s == null) throw StateError('no session');
        final relay = _relay!;
        final out = s.revoke();
        _endSession(SessionEnd.byWallet);
        return _send(StoredFrame(relay, out.id, out.frame));
      });

  void _endSession(SessionEnd by) {
    _session?.close();
    _session = null;
    _relay = null;
    _inbox.clear();
    _requests.clear();
    _refused.clear();
    _swapRequests.clear();
    _swapsForHost.clear();
    _accessRequests.clear();
    _emptyAccessRequests.clear();
    _signIns.clear();
    _sessionAddress = null;
    _pairedAt = null;
    app = null;
    phase = WalletPhase.idle;
    ended = by;
  }

  /// Deletes, oldest first, the mailbox copies of frames already stored
  /// here. A failure stops it and does not stop the caller: what is left is
  /// retried by the next [poll], which reports it as [Deferred].
  Future<void> _flushDeletes() async {
    _deleteFailure = null;
    while (_deletes.isNotEmpty) {
      final d = _deletes.first;
      try {
        await _mailbox(d.relay).delete(d.id);
      } on MailboxException catch (e) {
        lastError = e;
        _deleteFailure = e;
        break;
      }
      _deletes.removeAt(0);
      _handshakeDeletes.remove(d);
    }
    await _save();
  }

  /// One round: answer restored requests the rules now refuse, send the
  /// outbox, delete what was fetched, continue a
  /// handshake or fetch session frames, and start a rekey when one is due
  /// (§5.3).
  Future<Outcome<void>> poll() => _act(polling: true, () async {
        MailboxException? failed;
        await _answerRestored();
        try {
          await _flush();
        } on MailboxException catch (e) {
          failed = e;
        }
        // While the app has its turn (§2.2) DELETEs wait too.
        final deletes = !_parked;
        if (deletes) await _flushDeletes();
        final reaches = phase == WalletPhase.handshaking || phase == WalletPhase.paired;
        switch (phase) {
          case WalletPhase.handshaking:
            await _stepHandshake();
          case WalletPhase.paired:
            await _pollSession();
          case WalletPhase.confirming:
            if (handoff && _clock() > _approveBy) {
              await _dropUnapproved();
              throw const ConnectErrorExceptionExpired();
            }
          case WalletPhase.idle:
            break;
        }
        if (deletes && _deletes.isNotEmpty) failed ??= _deleteFailure;
        if (failed != null) throw failed;
        // The mailbox answered a round that fetched from it: an earlier
        // failure to reach it is over.
        if (reaches && lastError is MailboxException) lastError = null;
        return const Done(null);
      });

  Future<void> _pollSession() async {
    while (_inbox.isNotEmpty && _session != null) {
      await _process(_inbox.first);
    }
    final s = _session;
    if (s == null) return;
    final relay = _relay;
    if (relay == null) return;
    final now = _clock();
    final window = _pollWindow(now);
    final mailbox = _mailbox(relay);
    // An action waiting its turn ends the poll once one id is read: a wide
    // poll over Tor takes tens of seconds, and what it leaves unread stays
    // at the mailbox for the next one.
    var read = 0;
    bool go() => _session == s && _relay == relay && !_disposed && (read == 0 || _waiting == 0);
    final stored = <String>{}, seen = <String>{};
    var first = true;
    // Rounds, until one finds no frame.
    while (true) {
      final ids = _roundIds(s, first ? window : nextPollWindow, first: first, stored: stored, seen: seen);
      var found = false;
      final fetch = _Fetches(mailbox, ids, getsInFlight, go);
      try {
        for (var i = 0; i < ids.length; i++) {
          if (!go()) return;
          final id = ids[i];
          final frame = await fetch.answer(i);
          read++;
          if (frame == null) continue;
          found = true;
          _active();
          // The frame stays at the mailbox until it is persisted here: a GET
          // whose answer was lost, or a crash before this save, fetches it
          // again. Only after the save is it deleted at the mailbox.
          final f = StoredFrame(relay, id, frame);
          _inbox.add(f);
          _deletes.add(MailboxRef(relay, id));
          await _save();
          await _flushDeletes();
          await _process(f);
        }
      } finally {
        fetch.stop();
      }
      if (_session != s || _disposed) return;
      // Only a wide poll that read every id counts; one that failed or was
      // cut short leaves the next poll wide.
      if (first && window == widePollWindow && _waiting == 0) _lastWidePoll = now;
      first = false;
      if (!found) break;
      // Answers to what was read go out before the next round trip.
      if (_waiting == 0) await _flush();
    }
    if (window != nextPollWindow) _lastShortPoll = now;
    // Due at the epoch's interval, or when this side's offer has gone 14
    // days unaccepted and is sent again with the same key (§5.3).
    if (s.rekeyDue(_clock())) {
      final out = s.startRekey(_clock());
      _outbox.add(StoredFrame(relay, out.id, out.frame));
    }
    // rekey_due records the epoch start on first call; persist it.
    await _save();
    await _flush();
  }

  /// The ids one round of a poll reads, of each live epoch: one epoch, or
  /// two while the one before the last rekey is kept (§5.3).
  ///
  /// The [first] round reads the next [window] ids, and with a window above
  /// [nextPollWindow] the ids of stored keys, those a later frame passed over
  /// (§5.2). A later round reads the next id when this poll has not read it
  /// yet, and once each id a frame of this poll passed over: frames are
  /// stored in the order they are sent, so by then it holds its frame, or the
  /// frame is lost. No id is read a third time, so what a directory answers
  /// cannot keep a poll going.
  ///
  /// [stored] and [seen] hold what earlier rounds met, and are added to.
  static List<Uint8List> _roundIds(Session s, int window,
      {required bool first, required Set<String> stored, required Set<String> seen}) {
    final skipped = {for (final id in s.pollIds(0).ids) hexOf(id)};
    final ids = <Uint8List>[];
    for (final id in s.pollIds(window).ids) {
      final key = hexOf(id);
      if (skipped.contains(key)) {
        final passedNow = stored.add(key);
        if (first ? window > nextPollWindow : passedNow) ids.add(id);
      } else if (seen.add(key)) {
        ids.add(id);
      }
    }
    return ids;
  }

  /// The ids a poll starts with (§5.2). A regular poll reads the next id of
  /// each live epoch, and after a frame the one that follows. A frame lost at
  /// the directory (a restart of its store, or retention, §3) leaves the next
  /// id empty for good, so every [shortPollEvery] seconds a poll reads the
  /// next [shortPollWindow] and the ids of stored keys; and once per run and
  /// every [widePollEvery] seconds after, one reads every id the session can
  /// still open (`poll_ids` caps the window at MAX_SKIP + 1,
  /// core/src/session.rs), for frames past that many lost in a row.
  int _pollWindow(int now) {
    if (_due(_lastWidePoll, now, widePollEvery)) return widePollWindow;
    if (_due(_lastShortPoll, now, shortPollEvery)) return shortPollWindow;
    return nextPollWindow;
  }

  /// A clock set back counts as the interval passed.
  static bool _due(int? last, int now, int every) => last == null || now < last || now - last >= every;

  /// Ids of each live epoch a regular poll starts with.
  static const int nextPollWindow = 1;

  /// Ids of each live epoch read every [shortPollEvery] seconds.
  static const int shortPollWindow = 4;

  /// Seconds between polls over [shortPollWindow] ids.
  static const int shortPollEvery = 60;

  /// A window above `poll_ids`'s cap, so the session returns all it can open.
  static const int widePollWindow = 1 << 16;

  /// Seconds between wide polls in one run.
  static const int widePollEvery = 1800;

  /// Time between the timer's polls while nothing has happened for
  /// [activeFor] seconds; [pollEvery] when that is longer.
  static const Duration idlePollEvery = Duration(seconds: 5);

  /// Seconds after activity during which polls are [pollEvery] apart.
  static const int activeFor = 120;

  /// GETs of one poll out at once. Each is a round trip through the
  /// Oblivious HTTP relay; in sequence, a wide poll of `MAX_SKIP` + 1 ids
  /// costs that many round trips before a frame past the first empty id is
  /// read again.
  static const int getsInFlight = 8;

  /// Hands one fetched frame to the session and persists the session, the
  /// inbox and whatever the frame produced in one write.
  Future<void> _process(StoredFrame f) async {
    final s = _session!;
    Event? ev;
    try {
      ev = s.receive(Fetched(id: f.id, frame: f.frame));
    } on ConnectErrorException catch (e) {
      // Refused frames are dropped. A request that opened but broke a §6.2
      // rule still advanced the receive chain, so the session is saved.
      lastError = e;
    }
    _inbox.remove(f);
    switch (ev) {
      case EventPaymentRequest(:final requestId, :final uri, :final payments):
        _requests.add(IncomingRequest(requestId, uri, payments));
      case EventSwapPaymentRequest(:final requestId, :final payment):
        _swapRequests.add(IncomingSwapRequest(requestId, payment));
      case EventRequestStatusQuery(:final queryId, :final requestId):
        final out = await _answerRequestStatus(s, queryId, requestId);
        _outbox.add(StoredFrame(f.relay, out.id, out.frame));
      case EventTxStatusQuery(:final queryId, :final txids):
        final out = await _answerTxStatus(s, queryId, txids);
        _outbox.add(StoredFrame(f.relay, out.id, out.frame));
      case EventRekeyed(:final reply):
        if (reply != null) _outbox.add(StoredFrame(f.relay, reply.id, reply.frame));
      case EventAccessRequest(:final requestId, :final modules):
        // The core opened it, forgetting its oldest open request past 4
        // (ACCESS §2.2), whether or not the person is asked.
        if (_accessRequests.length >= 4) _accessRequests.removeAt(0);
        if (!_asksForSomething(modules, s.info().granted)) {
          // Nothing to show: modules 0 (how the app learns what is
          // supported), or nothing this wallet offers that the session
          // lacks. Answered at once with the grant unchanged (ACCESS §2.2).
          _answerUnchanged(s, f.relay, requestId);
        } else {
          _accessRequests.add(IncomingAccessRequest(requestId, modules));
        }
      case EventSignInRequest(:final request):
        _signIns.add(IncomingSignIn(request));
      case EventAddressQuery(:final queryId):
        final out = await _answerAddress(s, queryId);
        if (out != null) _outbox.add(StoredFrame(f.relay, out.id, out.frame));
      case EventHistoryQuery(:final queryId, :final cursor, :final full):
        final out = await _answerHistory(s, queryId, cursor, full);
        _outbox.add(StoredFrame(f.relay, out.id, out.frame));
      case EventRevoked():
        _endSession(SessionEnd.byApp);
      case EventAccessGrant():
      case EventAddress():
      case EventSignInPending():
      case EventSignIn():
      case EventHistory():
      case EventPaymentResult():
      case EventSwapPaymentResult():
      case EventRequestStatus():
      case EventTxStatus():
      case EventIgnored():
      case null:
        break;
    }
    await _save();
    _notify();
  }

  /// Asks [requestStatus] and seals its answer. A handler that throws, or
  /// an answer the core refuses (for example unknown for a request this
  /// session received), is answered as built, not sent: in doubt (§6.4).
  Future<Outgoing> _answerRequestStatus(Session s, Uint8List queryId, Uint8List requestId) async {
    RequestReport r;
    try {
      final h = requestStatus;
      r = h == null ? const RequestReport.inDoubt() : await h(requestId);
    } on Object catch (e) {
      lastError = e;
      r = const RequestReport.inDoubt();
    }
    RequestStatusAnswer answer(RequestReport r) => RequestStatusAnswer(
        queryId: queryId, requestId: requestId, state: r.state, txid: r.txid ?? Uint8List(32), height: r.height);
    try {
      return s.answerRequestStatus(answer(r));
    } on ConnectErrorException catch (e) {
      lastError = e;
      return s.answerRequestStatus(answer(const RequestReport.inDoubt()));
    }
  }

  /// Asks [txStatus] and seals its answer. A handler that throws, returns
  /// the wrong number of reports, or gives an answer the core refuses, is
  /// answered unread for every txid: in doubt (§6.5).
  Future<Outgoing> _answerTxStatus(Session s, Uint8List queryId, List<Uint8List> txids) async {
    List<TxReport> unread() => List.filled(txids.length, TxReport.unread);
    List<TxReport> reports;
    try {
      final h = txStatus;
      reports = h == null ? unread() : await h(txids);
      if (reports.length != txids.length) {
        throw StateError('txStatus returned ${reports.length} reports for ${txids.length} txids');
      }
    } on Object catch (e) {
      lastError = e;
      reports = unread();
    }
    TxStatusAnswer answer(List<TxReport> rs) => TxStatusAnswer(queryId: queryId, entries: [
          for (var i = 0; i < txids.length; i++)
            TxStatus(txid: txids[i], state: rs[i].state, height: rs[i].height, receivedZat: rs[i].receivedZat),
        ]);
    try {
      return s.answerTxStatus(answer(reports));
    } on ConnectErrorException catch (e) {
      lastError = e;
      return s.answerTxStatus(answer(unread()));
    }
  }

  /// Seals a grant of [granted]. A module the session holds and this wallet
  /// no longer offers is left out: `granted` holds only bits of `supported`
  /// (ACCESS §2.2), and the core refuses any other grant.
  Outgoing _grant(Session s, Uint8List? requestId, int granted, int since) {
    final held = granted & accessModules;
    return s.grantAccess(AccessDecision(
        requestId: requestId,
        supported: accessModules,
        granted: held,
        since: held & AccessModule.fullHistory != 0 ? since : 0));
  }

  /// Queues the answer to an AccessRequest with nothing for the person to
  /// decide: the grant as it stands.
  void _answerUnchanged(Session s, String relay, Uint8List requestId) {
    try {
      final info = s.info();
      final out = _grant(s, requestId, info.granted, info.fullHistorySince);
      _outbox.add(StoredFrame(relay, out.id, out.frame));
    } on ConnectErrorException catch (e) {
      lastError = e;
    }
  }

  /// Asks [sessionAddress] once per session and answers with what it gave;
  /// it is asked again when the core refuses the address kept. A handler
  /// that throws, or an address the core refuses, leaves the query
  /// unanswered: AddressAnswer has no unread state.
  Future<Outgoing?> _answerAddress(Session s, Uint8List queryId) async {
    Outgoing seal(String address) => s.answerAddress(AddressAnswer(queryId: queryId, address: address));
    try {
      if (_sessionAddress case final kept?) {
        try {
          return seal(kept);
        } on ConnectErrorException catch (e) {
          lastError = e;
        }
      }
      final address = await sessionAddress!();
      final out = seal(address);
      _sessionAddress = address;
      return out;
    } on Object catch (e) {
      lastError = e;
      return null;
    }
  }

  /// Asks [history] and seals its page. A handler that throws, or a page the
  /// core refuses, is answered unread.
  Future<Outgoing> _answerHistory(Session s, Uint8List queryId, int cursor, bool full) async {
    final since = full ? s.info().fullHistorySince : (_pairedAt ?? 0);
    HistoryAnswer unread() => HistoryAnswer(queryId: queryId, read: false, since: since, next: 0, entries: const []);
    try {
      final page = await history!(HistoryScope(cursor: cursor, full: full, since: since));
      return s.answerHistory(
          HistoryAnswer(queryId: queryId, read: true, since: since, next: page.next, entries: page.entries));
    } on Object catch (e) {
      lastError = e;
      return s.answerHistory(unread());
    }
  }

  // ------------------------------------------------------------- timer

  /// Polls until [stop] or [dispose]: every [pollEvery] during a pairing,
  /// while a frame waits to be sent, and for [activeFor] seconds after a
  /// frame was sent or received, a pairing was confirmed, this call or
  /// [onForeground]; otherwise every [idlePollEvery]. Actions of the wallet
  /// do not wait for the timer. A tick while the previous tick's poll is
  /// queued or running is skipped, so at most one timer poll waits ahead of
  /// any other action.
  void start() {
    stop();
    _running = true;
    _active();
  }

  /// A poll started by the timer is queued or running.
  bool _ticking = false;

  void _tick() {
    _timer = null;
    _arm();
    if (_ticking) return;
    _ticking = true;
    poll().whenComplete(() => _ticking = false);
  }

  /// Marks activity: the next [activeFor] seconds poll every [pollEvery].
  void _active() {
    _lastActive = _clock();
    _arm();
  }

  /// Sets the timer for the next poll; one already set is replaced only when
  /// polls are now closer together than when it was set.
  void _arm() {
    if (!_running || _disposed) return;
    final delay = _delay;
    if (_timer != null && delay >= _timerDelay) return;
    _timer?.cancel();
    _timerDelay = delay;
    _timer = Timer(delay, _tick);
  }

  Duration get _delay {
    final last = _lastActive;
    final now = _clock();
    final fast = phase == WalletPhase.handshaking ||
        phase == WalletPhase.confirming ||
        _outbox.isNotEmpty ||
        (last != null && now >= last && now - last < activeFor);
    return fast || pollEvery > idlePollEvery ? pollEvery : idlePollEvery;
  }

  void stop() {
    _running = false;
    _timer?.cancel();
    _timer = null;
  }

  @override
  void dispose() {
    _disposed = true;
    stop();
    _pairing?.close();
    _unconfirmed?.close();
    _session?.close();
    _http.close();
    super.dispose();
  }
}

/// GETs of [ids], at most [inFlight] out at once, started in id order;
/// [answer] gives the i-th answer, or its error, in any order of arrival.
/// A GET starts only while [_go] holds and before [stop].
class _Fetches {
  _Fetches(this._mailbox, this._ids, int inFlight, this._go)
      : _answers = List.generate(_ids.length, (_) => Completer<Uint8List?>()) {
    for (final c in _answers) {
      c.future.ignore(); // an answer never read is not an unhandled error
    }
    for (var k = 0; k < inFlight && k < _ids.length; k++) {
      _start();
    }
  }

  final Mailbox _mailbox;
  final List<Uint8List> _ids;
  final bool Function() _go;
  final List<Completer<Uint8List?>> _answers;
  var _next = 0;
  var _stopped = false;

  void _start() {
    if (_stopped || _next >= _ids.length || !_go()) return;
    final i = _next++;
    _mailbox.get(_ids[i]).then(_answers[i].complete, onError: _answers[i].completeError).whenComplete(_start);
  }

  Future<Uint8List?> answer(int i) => _answers[i].future;

  void stop() => _stopped = true;
}
