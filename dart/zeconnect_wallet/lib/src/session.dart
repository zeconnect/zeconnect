/// One app pairing run for a wallet: opening and polling, pausing while the
/// wallet is locked, the wake of §2.2, which request to show next, and the
/// record of every answer so that a status query or a restart reads what
/// was decided. The wallet supplies its hello, a secret store, its history
/// and its send; everything else is here.
library;

import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import 'connector.dart';
import 'mailbox.dart' show checkOwnRelay;
import 'ffi/zeconnect_ffi.dart' show Network, WalletHello, HandoffReturn;
import 'native.dart';
import 'records.dart';
import 'state.dart';

/// String secrets in the wallet's secure storage (Keychain / Keystore).
/// A store that cannot be read, such as a locked one, throws rather than
/// reading as empty: an open is then refused and nothing stored is
/// overwritten.
///
/// What is written here holds the session: it must stay on this device, out
/// of backups, device transfers and synced keychains, as [WalletStore] says.
abstract interface class SecretStrings {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
  Future<void> delete(String key);
}

/// The paying account's history, for status queries (§6.4, §6.5). Needed
/// only when the wallet's hello sets `queries`.
abstract interface class WalletLedger {
  /// Every transaction of [account], keyed by txid in explorer byte order,
  /// lower-case hex. Throws when the history cannot be read.
  Future<Map<String, HistoryTx>> history(String account);

  /// Whether [account] is scanned to the chain tip: only then is a txid
  /// missing from [history] said to be absent.
  bool fullyScanned(String account);
}

/// How a wallet's send of an approved request ended: [end], the txid in
/// explorer byte order when one is known, and a reason when not broadcast.
typedef SendResult = ({SendEnd end, String? txid, String reason});

enum SessionUnavailableKind {
  /// The native library is not loaded in this process.
  noLibrary,

  /// The wallet's network cannot pair: the hello function returned null.
  network,

  /// The saved pairing could not be read; [SessionUnavailable.cause] says
  /// why.
  savedConnectionUnreadable,
}

@immutable
final class SessionUnavailable {
  const SessionUnavailable(this.kind, [this.cause]);
  final SessionUnavailableKind kind;

  /// The error behind [SessionUnavailableKind.savedConnectionUnreadable],
  /// for the wallet's own diagnostics; the screens do not show it.
  final Object? cause;
}

/// The keys the session writes in [SecretStrings], each [keyPrefix] plus a
/// fixed suffix: the connector blob, the request records, and the account
/// the pairing pays from.
final class SessionKeys {
  const SessionKeys([this.keyPrefix = 'zeconnect_']);
  final String keyPrefix;
  String get connector => '${keyPrefix}connector_v1';
  String get records => '${keyPrefix}requests_v1';
  String get account => '${keyPrefix}account_v1';
}

final class _SecretBlobStore implements WalletStore {
  _SecretBlobStore(this._s, this._key);
  final SecretStrings _s;
  final String _key;

  /// Throws [FormatException], carrying none of the stored text, when it
  /// is not base64.
  @override
  Future<Uint8List?> read() async {
    final v = await _s.read(_key);
    if (v == null) return null;
    try {
      return base64Decode(v);
    } on FormatException {
      throw const FormatException('connector: not base64');
    }
  }

  @override
  Future<void> write(Uint8List bytes) => _s.write(_key, base64Encode(bytes));

  @override
  Future<void> delete() => _s.delete(_key);
}

/// The record of every request the session decided on. Read on every use,
/// so what a status query sees is what was last written.
///
/// [put] and [clear] take turns in call order: a [put] reads, changes and
/// writes the whole blob, so one that overlapped another would write back
/// a blob without the other's record.
final class RecordStore {
  RecordStore(this._s, this._key);
  final SecretStrings _s;
  final String _key;
  Future<void> _tail = Future.value();

  /// Throws when the store cannot be read or holds a blob this version
  /// cannot read: a status query then answers in doubt.
  Future<RequestRecords> load() async {
    final v = await _s.read(_key);
    return v == null ? RequestRecords() : RequestRecords.decode(v);
  }

  /// Records [rec] for [requestId] once every earlier [put] and [clear] has
  /// finished. Throws what the store throws; later calls still run.
  Future<void> put(Uint8List requestId, RequestRecord rec) => _inTurn(() async {
        final all = await load();
        all.byId[hexOf(requestId)] = rec;
        await _s.write(_key, all.encode());
      });

  /// Deletes every record once every earlier [put] and [clear] has finished.
  Future<void> clear() => _inTurn(() => _s.delete(_key));

  Future<void> _inTurn(Future<void> Function() f) {
    final run = _tail.then((_) => f());
    _tail = run.then((_) {}, onError: (Object _) {});
    return run;
  }
}

/// The reasons [ZeconnectSession] sends the app when the wallet's own
/// store or send fails. They name no exception: its text is the wallet's.
const recordsUnreadableReason = 'The wallet could not read its records.';
const notRecordedReason = 'The request could not be recorded.';
const sendStoppedReason = 'The wallet stopped while sending.';

/// A swap was approved while the wallet's request records could not be
/// read ([ZeconnectSession.paySwapAndAnswer]): nothing was signed and the
/// app was sent nothing.
class RecordsUnreadable implements Exception {
  const RecordsUnreadable();
  @override
  String toString() => 'RecordsUnreadable: $recordsUnreadableReason';
}

class ZeconnectSession extends ChangeNotifier {
  /// [hello] is read at each open; it returns null when the wallet's
  /// network cannot pair. [ledger] answers status queries and is required
  /// when the hello sets `queries`. [libraryLoaded] defaults to whether this
  /// package's native library is loaded. [httpClient] makes the HTTP client
  /// of each connection to the mailbox, so its requests take the wallet's own
  /// network route (Tor, when the wallet uses it); the connection closes
  /// what it returns. Without it each connection uses a direct `http.Client`.
  /// [ohttpRelay] is the URL of the wallet's own Oblivious HTTP relay, one that
  /// forwards to any directory that opts in; every mailbox operation goes to it
  /// and none to the relay an app's offer names (CONNECT §3.1).
  ZeconnectSession({
    required this.hello,
    required SecretStrings secrets,
    this.ledger,
    this.keys = const SessionKeys(),
    bool Function()? libraryLoaded,
    http.Client Function()? httpClient,
    String? ohttpRelay,
  })  : _ohttpRelay = ohttpRelay == null ? null : checkOwnRelay(ohttpRelay),
        _secrets = secrets,
        _libraryLoaded = libraryLoaded ?? (() => zeconnectLoaded),
        _httpClient = httpClient,
        records = RecordStore(secrets, keys.records);

  final WalletHello? Function() hello;
  final WalletLedger? ledger;
  final SessionKeys keys;
  final SecretStrings _secrets;
  final bool Function() _libraryLoaded;
  final http.Client Function()? _httpClient;
  final String? _ohttpRelay;
  final RecordStore records;

  WalletConnector? _connector;
  Future<void>? _opening;

  /// Why the session cannot run here; null when it can.
  SessionUnavailable? unavailable;

  /// The account this pairing pays from and answers for, as the wallet
  /// named it when the person confirmed the pairing.
  String? account;

  WalletConnector? get connector => _connector;

  bool _polling = false;

  /// Polling was started by [openForRequests]: it ends once nothing is
  /// paired and the outbox is empty.
  bool _untilIdle = false;
  bool _paused = false;

  /// Counts [pause] and [close] calls, so an open that finishes after one
  /// does not start polling.
  int _holds = 0;

  /// Counts [close] calls, so an open that finishes after one is dropped.
  int _closes = 0;

  /// True once the stored pairing is open and every request it already
  /// decided on has been answered ([recoverAnswered]).
  bool _recovered = false;
  final Set<String> _surfaced = {};

  /// Answers sent without a record because the store refused the write,
  /// by request id hex: read by status queries in this process only.
  final Map<String, RequestRecord> _unrecorded = {};

  /// Payments under way, by request id hex: a second approval of the same
  /// request while one runs waits for its answer and signs nothing.
  final Map<String, Future<Answer>> _paying = {};
  int _reviewsOpen = 0;
  bool _disposed = false;

  /// The package a handed-over pairing returns to on approval (Android).
  String? returnPackage;

  /// Opens the stored pairing, if any, and starts polling. A [pause] while
  /// the open is under way holds: polling then waits for the next open.
  Future<void> ensureOpen() async {
    final holds = _holds;
    await _ensureOpen();
    if (holds == _holds) _startPolling(untilIdle: false);
  }

  /// Opens the stored pairing, if any, and polls while one is stored or a
  /// frame waits to be sent, such as the Revoke of a [disconnect] made
  /// offline. With neither, the cost is the open's store reads.
  Future<void> openForRequests() async {
    final holds = _holds;
    await _ensureOpen();
    final c = _connector;
    if (holds != _holds || c == null || !_busy(c)) return;
    _startPolling(untilIdle: true);
  }

  static bool _busy(WalletConnector c) => c.phase != WalletPhase.idle || c.outboxLength > 0;

  /// Stops polling (the wallet locked). The connector stays open; the next
  /// [openForRequests] or [ensureOpen] resumes it.
  void pause() {
    _holds++;
    _polling = false;
    _paused = true;
    _connector?.stop();
  }

  /// Drops the open connector without touching the store (the wallet was
  /// reset): the next open reads the store again.
  void close() {
    _holds++;
    _closes++;
    _polling = false;
    _recovered = false;
    _opening = null;
    _connector?.removeListener(_onConnector);
    _connector?.dispose();
    _connector = null;
    account = null;
    unavailable = null;
    _surfaced.clear();
    notifyListeners();
  }

  void _startPolling({required bool untilIdle}) {
    final c = _connector;
    if (c == null) return;
    if (_polling) {
      if (!untilIdle) _untilIdle = false;
      return;
    }
    _polling = true;
    _untilIdle = untilIdle;
    _paused = false;
    c.start();
  }

  void _onConnector() {
    final c = _connector;
    if (c != null && _polling && _untilIdle && !_busy(c)) {
      _polling = false;
      c.stop();
    }
    notifyListeners();
  }

  Future<void> _ensureOpen() {
    final opening = _opening;
    if (opening != null) return opening;
    late final Future<void> f;
    f = _open().whenComplete(() {
      // An open that was refused, or whose recovery failed, is retried by
      // the next call; an open overtaken by [close] leaves the newer one in
      // place.
      if (!_recovered && identical(_opening, f)) _opening = null;
      if (!_disposed) notifyListeners();
    });
    return _opening = f;
  }

  Future<void> _open() async {
    final closes = _closes;
    if (_connector == null) await _openConnector();
    if (closes != _closes || _connector == null) return;
    await recoverAnswered();
    if (closes == _closes) _recovered = true;
  }

  /// Sets [_connector], or [unavailable], or neither when overtaken by
  /// [close] or [dispose]. The client taken from [_httpClient] is closed
  /// unless the connector set here holds it.
  Future<void> _openConnector() async {
    if (!_libraryLoaded()) {
      unavailable = const SessionUnavailable(SessionUnavailableKind.noLibrary);
      return;
    }
    final h = hello();
    if (h == null) {
      unavailable = const SessionUnavailable(SessionUnavailableKind.network);
      return;
    }
    if (h.queries && ledger == null) {
      throw StateError('a hello that sets queries needs a WalletLedger');
    }
    final client = _httpClient?.call();
    final WalletConnector c;
    try {
      c = WalletConnector(
        wallet: h,
        httpClient: client,
        ohttpRelay: _ohttpRelay,
        store: _SecretBlobStore(_secrets, keys.connector),
        requestStatus: h.queries ? _requestStatus : null,
        txStatus: h.queries ? _txStatus : null,
        refusedRequest: _refusedRequest,
      );
    } on Object {
      client?.close();
      rethrow;
    }
    final closes = _closes;
    var kept = false;
    try {
      final opened = await c.open();
      if (closes != _closes) return;
      if (opened is Refused) {
        unavailable = SessionUnavailable(
          SessionUnavailableKind.savedConnectionUnreadable,
          opened.cause,
        );
        return;
      }
      final acct = await _secrets.read(keys.account);
      if (closes != _closes) return;
      account = acct;
      unavailable = null;
      _connector = c;
      kept = true;
      c.addListener(_onConnector);
    } finally {
      if (!kept) c.dispose();
    }
  }

  /// Answers every queued request the wallet already decided on: a crash
  /// between recording a decision and sending it, or while signing.
  @visibleForTesting
  Future<void> recoverAnswered() async {
    final c = _connector;
    if (c == null) return;
    final all = await records.load();
    for (final r in c.requests) {
      final rec = all[r.requestId];
      if (rec == null) continue;
      await c.answer(r.requestId, answerFromRecord(rec));
    }
    for (final r in c.swapRequests) {
      final rec = all[r.requestId];
      if (rec == null) continue;
      final a = answerFromRecord(rec);
      final built = a is Broadcast || a is BuiltUnsent;
      // A built swap answer needs its deposit; a record without one stays
      // queued for the person rather than being answered wrongly.
      if (built && rec.deposit == null) continue;
      await c.answerSwap(r.requestId, a, deposit: built ? rec.deposit : null);
    }
  }

  /// The oldest request not yet shown on a review screen in this process,
  /// payment requests before swap requests: an [IncomingRequest] or an
  /// [IncomingSwapRequest], never one the rules now refuse
  /// ([IncomingSwapRequest.refused]). Null while the pairing is not open and
  /// recovered, or while a review screen is mounted.
  Object? get nextUnsurfaced {
    final c = _connector;
    if (c == null || !_recovered || c.phase != WalletPhase.paired || _reviewsOpen > 0) {
      return null;
    }
    for (final r in c.requests) {
      if (!_surfaced.contains(r.requestIdHex)) return r;
    }
    for (final r in c.swapRequests) {
      if (!r.refused && !_surfaced.contains(r.requestIdHex)) return r;
    }
    return null;
  }

  /// [requestIdHex] is being opened on a review screen: [nextUnsurfaced]
  /// does not return it again.
  void markSurfaced(String requestIdHex) => _surfaced.add(requestIdHex);

  /// A review screen for [requestIdHex] is mounted.
  void reviewOpened(String requestIdHex) {
    _surfaced.add(requestIdHex);
    _reviewsOpen++;
  }

  /// A review screen was unmounted. Listeners hear of it after the current
  /// frame's teardown, never during it.
  void reviewClosed() {
    if (_reviewsOpen > 0) _reviewsOpen--;
    scheduleMicrotask(() {
      if (!_disposed) notifyListeners();
    });
  }

  /// A wake (§2.2) while paired, or the wallet coming to the front: reads
  /// the mailbox now, so a request the app just stored opens as the wallet
  /// comes up. False, reading nothing, unless paired (a wake during a
  /// handshake belongs to the pairing screen) or while paused (unlocking
  /// starts polling, which reads it then).
  Future<bool> pollOnWake() async {
    final c = _connector;
    if (_paused || c == null || c.phase != WalletPhase.paired) return false;
    await c.onForeground();
    return true;
  }

  /// Starts pairing from [offerText]. A handed-over offer can be returned
  /// from (§2.2), and then no code is compared: on iOS always (the app is
  /// reached by its own return link as a Universal Link); on Android only
  /// with [returnPackage], the package that handed it over.
  Future<Outcome<String>> pair(String offerText, {bool handedOver = false, String? returnPackage}) async {
    await ensureOpen();
    final c = _connector;
    if (c == null) return Refused(unavailable ?? StateError('not open'));
    // Set before the handshake starts: the wake of §2.2 is announced while
    // it runs, and is sent to this package. An offer the connector will
    // refuse leaves the package of the pairing under way, whose wake may
    // be announced meanwhile.
    final before = this.returnPackage;
    final target = handedOver ? returnPackage : null;
    if (c.takesOffer) this.returnPackage = target;
    final o = await c.pairFromOfferText(
      offerText,
      handedOver: handedOver,
      canReturn: handedOver &&
          (defaultTargetPlatform == TargetPlatform.iOS || returnPackage != null),
    );
    this.returnPackage = o is Done ? target : (c.phase == WalletPhase.idle ? null : before);
    return o;
  }

  /// The codes match, or the person approved the app (§2.2: the value is
  /// the return to deliver). [account] pays this app's requests from now on.
  Future<Outcome<HandoffReturn?>> confirm(String account) async {
    final c = _connector!;
    await _secrets.write(keys.account, account);
    final o = await c.confirm();
    if (o is Done) {
      this.account = account;
    } else {
      await _secrets.delete(keys.account);
    }
    notifyListeners();
    return o;
  }

  Future<Outcome<void>> reject() => _connector!.reject();

  Future<Outcome<void>> disconnect() async {
    final o = await _connector!.revoke();
    await _secrets.delete(keys.account);
    await records.clear();
    _unrecorded.clear();
    account = null;
    notifyListeners();
    return o;
  }

  /// Records [answer] for [requestId], then sends it. The record is written
  /// first so that a status query, or a restart, reads what was answered.
  Future<Outcome<void>> answer(Uint8List requestId, Answer answer) async {
    await records.put(requestId, recordFor(answer));
    return _connector!.answer(requestId, answer);
  }

  /// Records [answer] for swap request [requestId], then sends it with
  /// [deposit] (required with a built answer, refused otherwise).
  Future<Outcome<void>> answerSwap(Uint8List requestId, Answer answer, {SwapDeposit? deposit}) async {
    await records.put(requestId, recordFor(answer, deposit: deposit));
    return _connector!.answerSwap(requestId, answer, deposit: deposit);
  }

  /// Pays approved request [requestId] with [send] and answers the app.
  /// The request is recorded as being signed before [send] runs; when that
  /// record cannot be written nothing is sent, [release] runs, and the
  /// answer is notBuilt. A [send] that throws may have signed: the answer
  /// is builtUnsent (§6.3, in doubt). [send] runs at most once per request:
  /// a request already recorded, or answered unrecorded in this process, is
  /// answered again from that record and [release] runs, and an approval
  /// made while one is under way waits for its answer. When the store
  /// cannot be read nothing is signed and the answer is builtUnsent, in
  /// doubt. An outcome whose record cannot be written is still answered,
  /// unrecorded.
  Future<Answer> payAndAnswer(
    Uint8List requestId,
    Future<SendResult> Function() send, {
    Future<void> Function()? release,
  }) =>
      _payAndAnswer(requestId, send, release: release);

  /// [payAndAnswer] for a swap request, whose answer carries [deposit]: the
  /// deposit the wallet's quote named, recorded before signing. When the
  /// store cannot be read nothing is signed, [release] runs, the app is
  /// sent nothing, and this throws [RecordsUnreadable]: an answer in doubt
  /// needs the deposit of a signing that may have happened, which only the
  /// store holds (SWAP §2, Result). The request stays queued.
  Future<Answer> paySwapAndAnswer(
    Uint8List requestId,
    SwapDeposit deposit,
    Future<SendResult> Function() send, {
    Future<void> Function()? release,
  }) =>
      _payAndAnswer(requestId, send, release: release, deposit: deposit);

  Future<Answer> _payAndAnswer(
    Uint8List requestId,
    Future<SendResult> Function() send, {
    Future<void> Function()? release,
    SwapDeposit? deposit,
  }) {
    final key = hexOf(requestId);
    final running = _paying[key];
    if (running != null) return running.whenComplete(() => release?.call());
    final paying = _payOnce(requestId, send, release: release, deposit: deposit);
    _paying[key] = paying;
    return paying.whenComplete(() {
      _paying.remove(key);
      if (!_disposed) notifyListeners();
    });
  }

  /// Whether an approved request is being paid in this process
  /// ([payAndAnswer], [paySwapAndAnswer]). Listeners hear when one ends.
  bool get paying => _paying.isNotEmpty;

  Future<Answer> _payOnce(
    Uint8List requestId,
    Future<SendResult> Function() send, {
    Future<void> Function()? release,
    SwapDeposit? deposit,
  }) async {
    final c = _connector!;
    Future<Outcome<void>> send_(Answer a, SwapDeposit? d) =>
        deposit == null ? c.answer(requestId, a) : c.answerSwap(requestId, a, deposit: d);

    // A request whose signing began is never signed again: its recorded
    // answer is what the app hears (§6.3, no remedy for an overpayment).
    final RequestRecord? held;
    try {
      held = _unrecorded[hexOf(requestId)] ?? (await records.load())[requestId];
    } on Object {
      // An unreadable store may hold a signing record: nothing is signed,
      // and a payment request is answered in doubt rather than notBuilt
      // (§6.3), held for status queries. A swap answer in doubt needs a
      // deposit, so a swap request stays queued for a later approval.
      await release?.call();
      if (deposit != null) throw const RecordsUnreadable();
      const a = BuiltUnsent(reason: recordsUnreadableReason);
      _unrecorded[hexOf(requestId)] = recordFor(a);
      await send_(a, null);
      return a;
    }
    if (held != null) {
      await release?.call();
      final a = answerFromRecord(held);
      final built = a is Broadcast || a is BuiltUnsent;
      // A built swap answer needs the deposit recorded with it; without one
      // the request stays queued, as at a restart (recoverAnswered).
      if (deposit != null && built && held.deposit == null) return a;
      await send_(a, built ? held.deposit : null);
      return a;
    }
    // A deposit the result cannot carry would leave a signed deposit with no
    // answer the core accepts: refused before anything is recorded or sent.
    final unreportable = deposit == null ? null : swapDepositProblem(deposit);
    if (unreportable != null) {
      await release?.call();
      final a = NotBuilt(unreportable);
      await answerSwap(requestId, a);
      return a;
    }
    try {
      await records.put(requestId, RequestRecord(RecordState.signing, deposit: deposit));
    } on Object {
      // Nothing was signed. The store that refused this write would refuse
      // the answer's record too, so the answer is sent unrecorded and held
      // in memory: a status query in this process reads notBuilt, and one
      // after a restart is answered in doubt.
      await release?.call();
      final a = NotBuilt(notRecordedReason);
      _unrecorded[hexOf(requestId)] = recordFor(a);
      await send_(a, null);
      return a;
    }
    Answer a;
    try {
      final r = await send();
      a = answerForSend(r.end, txid: r.txid, reason: r.reason);
    } on Object {
      a = answerForSend(SendEnd.storedNotSent, reason: sendStoppedReason);
    }
    final d = deposit != null && (a is Broadcast || a is BuiltUnsent) ? deposit : null;
    try {
      await records.put(requestId, recordFor(a, deposit: d));
    } on Object {
      // The store refused the outcome after the send: the answer still goes
      // to the app, held in memory so that a status query or another
      // approval in this process reads it, not the signing record.
      _unrecorded[hexOf(requestId)] = recordFor(a, deposit: d);
    }
    await send_(a, d);
    return a;
  }


  Future<Map<String, HistoryTx>> _history() async {
    final acct = account;
    if (acct == null) throw StateError('no account for this connection');
    return ledger!.history(acct);
  }

  Future<RequestReport> _requestStatus(Uint8List requestId) async =>
      requestReport(_unrecorded[hexOf(requestId)] ?? (await records.load())[requestId], _history);

  /// The answer to a restored request the core's rules now refuse: what is
  /// recorded for it, or notBuilt when nothing is, since [_payOnce] records a
  /// request before it signs. That answer is recorded too, so a status query
  /// reads the same.
  Future<Answer> _refusedRequest(Uint8List requestId) async {
    final held = _unrecorded[hexOf(requestId)] ?? (await records.load())[requestId];
    if (held != null) return answerFromRecord(held);
    final key = hexOf(requestId);
    final swap = _connector?.swapRequests.any((r) => r.requestIdHex == key) ?? false;
    final a = NotBuilt(swap ? refusedSwapReason : refusedPayeeReason);
    try {
      await records.put(requestId, recordFor(a));
    } on Object {
      _unrecorded[hexOf(requestId)] = recordFor(a);
    }
    return a;
  }

  Future<List<TxReport>> _txStatus(List<Uint8List> txids) async {
    final acct = account;
    final scanned = acct != null && ledger!.fullyScanned(acct);
    return txReports(txids, fullyScanned: scanned, history: scanned ? await _history() : const {});
  }

  @override
  void dispose() {
    _disposed = true;
    _holds++;
    _closes++; // an open under way is dropped, and its client closed
    _connector?.removeListener(_onConnector);
    _connector?.dispose();
    super.dispose();
  }
}

/// The network a wallet declares for [name] ('main', 'test'), or null for
/// any other: CONNECT §6.1 pairs main and test only in release builds.
Network? networkNamed(String name) => switch (name) {
      'main' => Network.main,
      'test' => Network.test,
      _ => null,
    };
