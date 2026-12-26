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

  /// The height up to which [account] is scanned with no block left out:
  /// below the start of any range still to be scanned or rescanned.
  Future<int> scannedTo(String account);

  /// The expiry height of a transaction the wallet would build for [account]
  /// now; more when signing can take longer than [signingMargin] blocks to
  /// start, as with a hardware signer. Read before each signing, which needs
  /// it: when this throws, or gives a height not above [scannedTo], nothing
  /// is signed and the app hears notBuilt. A transaction with no expiry height
  /// must not be built for a request (§6.3).
  Future<int> expiryHeight(String account);

  /// The mined transactions of [account] that pay every one of [outputs],
  /// (address, zatoshi), each by an output of its own. Asked only to settle a
  /// request whose signing outcome is unknown, once the account is scanned
  /// past the height it could be mined at: an empty list tells the app it was
  /// not paid, and it may then ask for the payment again.
  ///
  /// An address is the one the request named, a Unified Address with every
  /// receiver its owner chose, or a swap's transparent deposit address. Match
  /// by receiver, never by comparing text: a transaction pays one receiver of a
  /// Unified Address, and a wallet that found it by a scan or a rescan holds
  /// that receiver alone, encoded as an address of its own. An output pays
  /// (address, zatoshi) when its receiver is the Orchard receiver of that
  /// address, or the same transparent address, and its value is that amount.
  /// Throw when the outputs of a sent transaction cannot be read, or its
  /// receivers cannot be told.
  Future<List<MinedPayment>> paying(String account, List<(String, int)> outputs);
}

/// Blocks added to [WalletLedger.expiryHeight] for the time between reading
/// it and building the transaction: about two hours at 75 s a block. A doubt
/// is settled no earlier.
const signingMargin = 100;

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
///
/// Records of requests that ended unsigned are bounded
/// ([RequestRecords.dropOldUnsigned]); [pending] says which requests, by id
/// hex, still wait for their result.
final class RecordStore {
  RecordStore(this._s, this._key, {bool Function(String idHex)? pending}) : _pending = pending ?? ((_) => false);
  final SecretStrings _s;
  final String _key;
  final bool Function(String idHex) _pending;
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
        final key = hexOf(requestId);
        all.byId.remove(key); // the latest decided is the last
        all.byId[key] = rec;
        await _write(all);
      });

  /// Records [rec] unless [requestId] has a record already, and returns the
  /// one that stands: a request is decided once.
  Future<RequestRecord> putIfAbsent(Uint8List requestId, RequestRecord rec) async {
    late RequestRecord stands;
    await _inTurn(() async {
      final all = await load();
      stands = all.byId.putIfAbsent(hexOf(requestId), () => rec);
      if (identical(stands, rec)) await _write(all);
    });
    return stands;
  }

  Future<void> _write(RequestRecords all) {
    all.dropOldUnsigned(pending: _pending);
    return _s.write(_key, all.encode());
  }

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
const quoteExpiredReason = 'The quote expired before the deposit was signed.';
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
  /// and none to the relay an app's offer names (CONNECT §3.1). Without it the
  /// wallet's IP address goes to the relay each app named.
  ZeconnectSession({
    required this.hello,
    required SecretStrings secrets,
    this.ledger,
    this.keys = const SessionKeys(),
    bool Function()? libraryLoaded,
    http.Client Function()? httpClient,
    String? ohttpRelay,
    @visibleForTesting int Function()? clock,
  })  : _clock = clock,
        _ohttpRelay = ohttpRelay == null ? null : checkOwnRelay(ohttpRelay),
        _secrets = secrets,
        _libraryLoaded = libraryLoaded ?? (() => zeconnectLoaded),
        _httpClient = httpClient {
    records = RecordStore(secrets, keys.records, pending: (id) => _connector?.isPending(id) ?? true);
  }

  final WalletHello? Function() hello;
  final WalletLedger? ledger;
  final SessionKeys keys;
  final SecretStrings _secrets;
  final bool Function() _libraryLoaded;
  final http.Client Function()? _httpClient;
  final String? _ohttpRelay;
  final int Function()? _clock;
  late final RecordStore records;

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

  /// Ids recorded as being signed whose [WalletConnector.markSigning] has not
  /// passed: nothing is signed for them yet.
  final Set<String> _ungated = {};
  int _reviewsOpen = 0;
  bool _disposed = false;

  /// The store may hold the account and the records of a pairing: they go when
  /// it ends ([_forgetPairing]).
  bool _keepsPairing = false;

  /// [_forgetPairing] under way, and how many have begun: a payment that began
  /// before one records nothing after it.
  Future<void>? _forgetting;
  int _forgotten = 0;

  /// Approvals, answers and disconnects under way. A wake waits for them.
  int _deciding = 0;
  bool _wakeWaits = false;

  /// The package a handed-over pairing returns to on approval (Android).
  String? returnPackage;

  /// Opens the stored pairing, if any, and starts polling. A [pause] while
  /// the open is under way holds: polling then waits for the next open.
  Future<void> ensureOpen() async {
    final holds = _holds;
    await _ensureOpen();
    if (holds != _holds) return;
    _resume();
    _startPolling(untilIdle: false);
  }

  /// Opens the stored pairing, if any, and polls while one is stored or a
  /// frame waits to be sent, such as the Revoke of a [disconnect] made
  /// offline. With neither, the cost is the open's store reads.
  Future<void> openForRequests() async {
    final holds = _holds;
    await _ensureOpen();
    if (holds != _holds) return;
    _resume();
    final c = _connector;
    if (c == null || !_busy(c)) return;
    _startPolling(untilIdle: true);
  }

  /// Whether the wallet is locked: [pause] was called, and neither
  /// [openForRequests] nor [ensureOpen] has finished since. An offer another
  /// app hands over meanwhile waits ([SessionHandoff]).
  bool get paused => _paused;

  void _resume() {
    if (!_paused || _disposed) return;
    _paused = false;
    notifyListeners();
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
    c.start();
  }

  void _onConnector() {
    final c = _connector;
    if (c != null && _polling && _untilIdle && !_busy(c)) {
      _polling = false;
      c.stop();
    }
    // The pairing ended; a store that refuses is asked again at the next poll.
    if (c != null && _keepsPairing && !c.sessionHeld) _forgetPairing().ignore();
    notifyListeners();
  }

  /// Deletes what the store holds of a pairing that ended: its account and its
  /// records. Throws what the store throws.
  Future<void> _forgetPairing() => _forgetting ??= _forget().whenComplete(() => _forgetting = null);

  Future<void> _forget() async {
    _forgotten++;
    account = null;
    _unrecorded.clear();
    await _secrets.delete(keys.account);
    await records.clear();
    _keepsPairing = false;
  }

  /// Runs [f], an action of the person's, ahead of any wake that comes
  /// meanwhile, which is then read after it.
  Future<T> _decision<T>(Future<T> Function() f) async {
    _deciding++;
    try {
      return await f();
    } finally {
      if (--_deciding == 0 && _wakeWaits) {
        _wakeWaits = false;
        unawaited(pollOnWake());
      }
    }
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
    final c = _connector;
    if (closes != _closes || c == null) return;
    if (c.sessionHeld) {
      await recoverAnswered();
    } else if (account != null || await _secrets.read(keys.records) != null) {
      // The pairing ended before this process could delete them.
      _keepsPairing = true;
      await _forgetPairing().catchError((Object _) {}); // asked again by [_onConnector] and [confirm]
    }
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
        clock: _clock,
        store: _SecretBlobStore(_secrets, keys.connector),
        requestStatus: h.queries ? _requestStatus : null,
        txStatus: h.queries ? _txStatus : null,
        recordedAnswer: _recordedAnswer,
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
      _keepsPairing = c.sessionHeld;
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
      if (rec == null && !r.signing) continue;
      await c.answer(r.requestId, rec == null ? _lostRecord : answerFromRecord(rec));
    }
    for (final r in c.swapRequests) {
      final rec = all[r.requestId];
      // Not decided; or signing began and the record that names its deposit is
      // gone, and then it stays until the pairing ends (SWAP §2, Result).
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
  /// ([IncomingSwapRequest.refused]) or one whose signing began. Null while the pairing is not open and
  /// recovered, or while a review screen is mounted.
  Object? get nextUnsurfaced {
    final c = _connector;
    if (c == null || !_recovered || c.phase != WalletPhase.paired || _reviewsOpen > 0) {
      return null;
    }
    for (final r in c.requests) {
      if (!r.signing && !_surfaced.contains(r.requestIdHex)) return r;
    }
    for (final r in c.swapRequests) {
      if (!r.refused && !r.signing && !_surfaced.contains(r.requestIdHex)) return r;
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
  /// starts polling, which reads it then). Any app can send wakes: however
  /// many arrive, one read waits, and while the person's approval, answer or
  /// disconnect is under way it waits for that.
  Future<bool> pollOnWake() async {
    final c = _connector;
    if (_disposed || _paused || c == null || c.phase != WalletPhase.paired) return false;
    if (_deciding > 0) {
      _wakeWaits = true;
      return true;
    }
    await c.onForeground();
    return true;
  }

  /// Starts pairing from [offerText]. A handed-over offer can be returned
  /// from (§2.2), and then no code is compared: on iOS always (the app is
  /// reached by its own return link as a Universal Link); on Android only
  /// with [returnPackage], the package that handed it over. This opens the
  /// session as [ensureOpen] does: a handed-over offer is not passed while the
  /// wallet is locked ([SessionHandoff.events] holds it until then).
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
    // Refused by the connector: the account of a pairing it holds stays.
    if (c.phase != WalletPhase.confirming) return c.confirm();
    // Of the pairing before this one.
    if (_keepsPairing || _forgetting != null) await _forgetPairing();
    await _secrets.write(keys.account, account);
    // Set first: the connector is paired while it still sends its first frame.
    this.account = account;
    final o = await c.confirm();
    if (o is! Done) {
      this.account = null;
      await _secrets.delete(keys.account);
    }
    _keepsPairing = c.sessionHeld;
    notifyListeners();
    return o;
  }

  Future<Outcome<void>> reject() => _connector!.reject();

  /// Ends the pairing ([WalletConnector.revoke]): the app hears of every
  /// request it has no result for, then that the pairing is over. Call it
  /// also before the wallet or [account] is erased. The records stay when the
  /// end could not be saved, since the stored pairing may open again.
  Future<Outcome<void>> disconnect() => _decision(() async {
        final c = _connector!;
        final o = await c.revoke();
        if (c.sessionHeld) return o;
        await _forgetPairing();
        notifyListeners();
        return o;
      });

  /// Records [answer] for [requestId], then sends it. The record is written
  /// first so that a status query, or a restart, reads what was answered. A
  /// request recorded before is answered from that record. Refused
  /// ([SigningRefused], [SigningBar.begun]) for one being paid, and, with
  /// [Declined] or [NotBuilt], for one whose signing began and whose record is
  /// gone: a transaction for it may exist.
  Future<Outcome<void>> answer(Uint8List requestId, Answer answer) => _decision(() async {
        final rec = await _decide(requestId, recordFor(answer));
        if (rec == null) return const Refused(SigningRefused(SigningBar.begun));
        return _connector!.answer(requestId, answerFromRecord(rec));
      });

  /// The record [requestId] is answered from: the one that stands, else
  /// [fresh], now recorded. Null when [answer] refuses it. A request the
  /// connector no longer holds is not recorded: it refuses the answer.
  Future<RequestRecord?> _decide(Uint8List requestId, RequestRecord fresh) async {
    final key = hexOf(requestId);
    if (_paying.containsKey(key)) return null;
    if (_unrecorded[key] case final held?) return held;
    final unbuilt = fresh.state == RecordState.declined || fresh.state == RecordState.notBuilt;
    if (unbuilt && _connector!.signingBar(requestId) == SigningBar.begun) return (await records.load())[requestId];
    if (!_connector!.isPending(key)) return fresh;
    return records.putIfAbsent(requestId, fresh);
  }

  /// Records [answer] for swap request [requestId], then sends it with
  /// [deposit] (required with a built answer, refused otherwise). Refused as
  /// [answer].
  Future<Outcome<void>> answerSwap(Uint8List requestId, Answer answer, {SwapDeposit? deposit}) =>
      _decision(() async {
        final rec = await _decide(requestId, recordFor(answer, deposit: deposit));
        if (rec == null) return const Refused(SigningRefused(SigningBar.begun));
        return _connector!.answerSwap(requestId, answerFromRecord(rec), deposit: rec.deposit);
      });

  /// Pays approved request [requestId] with [send] and answers the app.
  /// The request is recorded as being signed before [send] runs, with the
  /// height after which nothing signed for it can be mined
  /// ([WalletLedger.expiryHeight]); when that cannot be read or written
  /// nothing is sent, [release] runs, and the answer is notBuilt. So it is
  /// when [WalletConnector.markSigning] refuses the request, read last: it
  /// expired, was withdrawn, or the pairing ended. A [send] that throws may have signed: the answer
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
  /// deposit the wallet's quote named, recorded before signing. [expiresAt] is
  /// the deadline that quote carries, null for none. It is read last, right
  /// before [send]: at or past it nothing is signed, [release] runs and the
  /// answer is notBuilt (SWAP §2 rule 6). When the
  /// store cannot be read nothing is signed, [release] runs, the app is
  /// sent nothing, and this throws [RecordsUnreadable]: an answer in doubt
  /// needs the deposit of a signing that may have happened, which only the
  /// store holds (SWAP §2, Result). The request stays queued.
  Future<Answer> paySwapAndAnswer(
    Uint8List requestId,
    SwapDeposit deposit,
    Future<SendResult> Function() send, {
    required DateTime? expiresAt,
    Future<void> Function()? release,
  }) =>
      _payAndAnswer(requestId, send, release: release, deposit: deposit, expiresAt: expiresAt);

  Future<Answer> _payAndAnswer(
    Uint8List requestId,
    Future<SendResult> Function() send, {
    Future<void> Function()? release,
    SwapDeposit? deposit,
    DateTime? expiresAt,
  }) {
    final key = hexOf(requestId);
    final running = _paying[key];
    if (running != null) return running.whenComplete(() => release?.call());
    final paying =
        _decision(() => _payOnce(requestId, send, release: release, deposit: deposit, expiresAt: expiresAt));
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
    DateTime? expiresAt,
  }) async {
    final c = _connector!;
    Future<Outcome<void>> send_(Answer a, SwapDeposit? d) =>
        deposit == null ? c.answer(requestId, a) : c.answerSwap(requestId, a, deposit: d);

    final key = hexOf(requestId);
    // Once the pairing is forgotten nothing more is recorded for it.
    final forgotten = _forgotten;
    // Nothing was signed: the answer is notBuilt, held in memory when the
    // store refuses its record. A status query in this process reads it, and
    // one after a restart is answered in doubt.
    Future<Answer> unsigned(String reason) async {
      final a = NotBuilt(reason);
      if (forgotten != _forgotten) return a;
      try {
        await records.put(requestId, recordFor(a));
      } on Object {
        _unrecorded[key] = recordFor(a);
      }
      await send_(a, null);
      return a;
    }

    // A request whose signing began is never signed again: its recorded
    // answer is what the app hears (§6.3, no remedy for an overpayment).
    RequestRecord? held;
    try {
      held = _unrecorded[key] ?? (await records.load())[requestId];
      if (held == null && c.signingBar(requestId) == SigningBar.begun) throw const RecordsUnreadable();
    } on Object {
      // An unreadable store may hold a signing record: nothing is signed,
      // and a payment request is answered in doubt rather than notBuilt
      // (§6.3), held for status queries. A swap answer in doubt needs a
      // deposit, so a swap request stays queued for a later approval.
      await release?.call();
      if (deposit != null) throw const RecordsUnreadable();
      _unrecorded[key] = recordFor(_lostRecord);
      await send_(_lostRecord, null);
      return _lostRecord;
    }
    if (held == null && c.signingBar(requestId) == SigningBar.ended) {
      await release?.call();
      return const NotBuilt(disconnectedReason);
    }
    // A deposit the result cannot carry would leave a signed deposit with no
    // answer the core accepts: refused before anything is recorded or sent.
    final unreportable = held != null || deposit == null ? null : swapDepositProblem(deposit);
    if (unreportable != null) {
      await release?.call();
      return unsigned(unreportable);
    }
    SigningWindow? window;
    if (held == null) {
      _ungated.add(key);
      try {
        window = await _signingWindow(requestId, deposit);
        if (forgotten != _forgotten) throw StateError('the pairing ended');
        final rec = RequestRecord(RecordState.signing, deposit: deposit, window: window);
        final stands = await records.putIfAbsent(requestId, rec);
        if (!identical(stands, rec)) held = stands;
      } on Object {
        _ungated.remove(key);
        await release?.call();
        return unsigned(forgotten == _forgotten ? notRecordedReason : disconnectedReason);
      }
    }
    if (held != null) {
      _ungated.remove(key);
      await release?.call();
      final a = answerFromRecord(held);
      final built = a is Broadcast || a is BuiltUnsent;
      // A built swap answer needs the deposit recorded with it; without one
      // the request stays queued, as at a restart (recoverAnswered).
      if (deposit != null && built && held.deposit == null) return a;
      await send_(a, built ? held.deposit : null);
      return a;
    }
    // Read last, after everything that can wait: a withdrawal, the end time
    // or a Revoke that came meanwhile stops the signing here.
    final gate = await c.markSigning(requestId);
    _ungated.remove(key);
    if (gate is! Done) {
      await release?.call();
      final bar = switch (gate) {
        Refused(cause: SigningRefused(:final bar)) => bar,
        _ => null, // the mark could not be stored
      };
      if (bar == SigningBar.ended) return const NotBuilt(disconnectedReason);
      // Answered by the connector meanwhile: its record says how.
      if (bar == SigningBar.answered) {
        final now = _unrecorded[key] ?? (await records.load())[requestId];
        if (now != null && now.state != RecordState.signing) return answerFromRecord(now);
      }
      return unsigned(switch (bar) {
        SigningBar.expired => requestExpiredReason,
        SigningBar.withdrawn => requestWithdrawnReason,
        SigningBar.refused => deposit == null ? refusedPayeeReason : refusedSwapReason,
        _ => notRecordedReason,
      });
    }
    // The gate waits its turn behind the mailbox, so the quote's deadline is
    // read after it. Nothing is signed yet, and the record says so.
    if (expiresAt != null && !_now().isBefore(expiresAt)) {
      await release?.call();
      return unsigned(quoteExpiredReason);
    }
    Answer a;
    try {
      final r = await send();
      a = answerForSend(r.end, txid: r.txid, reason: r.reason);
    } on Object {
      a = answerForSend(SendEnd.storedNotSent, reason: sendStoppedReason);
    }
    if (forgotten != _forgotten) return a;
    final d = deposit != null && (a is Broadcast || a is BuiltUnsent) ? deposit : null;
    try {
      await records.put(requestId, recordFor(a, deposit: d, window: window));
    } on Object {
      // The store refused the outcome after the send: the answer still goes
      // to the app, held in memory so that a status query or another
      // approval in this process reads it, not the signing record.
      _unrecorded[key] = recordFor(a, deposit: d, window: window);
    }
    await send_(a, d);
    return a;
  }

  DateTime _now() => switch (_clock) {
        null => DateTime.now(),
        final clock => DateTime.fromMillisecondsSinceEpoch(clock() * 1000),
      };

  /// The answer when signing began and the record of it cannot be read.
  static const _lostRecord = BuiltUnsent(reason: recordsUnreadableReason);

  /// What [settleDoubt] needs if signing [requestId] ends without a recorded
  /// outcome; null without a [ledger], which a wallet that answers status
  /// queries has.
  Future<SigningWindow?> _signingWindow(Uint8List requestId, SwapDeposit? deposit) async {
    final l = ledger;
    if (l == null) return null;
    final acct = account;
    if (acct == null) throw StateError('no account for this connection');
    final key = hexOf(requestId);
    final from = await l.scannedTo(acct);
    final expiry = await l.expiryHeight(acct);
    if (expiry <= from) throw StateError('expiryHeight $expiry is not above the scanned height $from');
    return SigningWindow(from: from, until: expiry + signingMargin, outputs: [
      if (deposit == null)
        for (final r in _connector!.requests.where((r) => r.requestIdHex == key))
          for (final p in r.payments) (p.address, p.amountZat)
      else
        for (final r in _connector!.swapRequests.where((r) => r.requestIdHex == key))
          (deposit.depositAddress, r.payment.zat),
    ]);
  }

  Future<Map<String, HistoryTx>> _history() async {
    final acct = account;
    if (acct == null) throw StateError('no account for this connection');
    return ledger!.history(acct);
  }

  Future<RequestReport> _requestStatus(Uint8List requestId) async {
    final key = hexOf(requestId);
    var rec = _unrecorded[key] ?? (await records.load())[requestId];
    if (rec != null && rec.inDoubt && !_paying.containsKey(key)) rec = await _settled(key, requestId, rec);
    return requestReport(rec, _history);
  }

  /// [rec] once its doubt is settled ([settleDoubt]), recorded so that it
  /// stays so; [rec] itself while it cannot be.
  Future<RequestRecord> _settled(String key, Uint8List requestId, RequestRecord rec) async {
    final acct = account;
    if (rec.window == null || acct == null || ledger == null) return rec;
    final others = (await records.load()).byId.entries.followedBy(_unrecorded.entries);
    final now = await settleDoubt(
      rec,
      scannedTo: () => ledger!.scannedTo(acct),
      paying: (outputs) => ledger!.paying(acct, outputs),
      claimed: (txid) => others.any((e) => e.key != key && e.value.txid?.toLowerCase() == txid),
    );
    if (identical(now, rec)) return rec;
    try {
      await records.put(requestId, now);
      _unrecorded.remove(key);
    } on Object {
      _unrecorded[key] = now;
    }
    return now;
  }

  /// The answer to a request the person no longer decides: what is recorded
  /// for it, or notBuilt when nothing is, since [_payOnce] records a request
  /// and passes [WalletConnector.markSigning] before it signs. That answer is
  /// recorded too, so a status query reads the same.
  Future<RecordedAnswer> _recordedAnswer(PendingRequest r, String reason) async {
    final key = r.requestIdHex;
    final fresh = recordFor(NotBuilt(reason));
    RequestRecord rec;
    if (!r.signing && _ungated.contains(key)) {
      rec = fresh;
      try {
        await records.put(r.requestId, rec);
      } on Object {
        _unrecorded[key] = rec;
      }
    } else {
      final held = _unrecorded[key] ?? (await records.load())[r.requestId];
      if (held == null && r.signing) throw const RecordsUnreadable();
      try {
        rec = held ?? await records.putIfAbsent(r.requestId, fresh);
      } on Object {
        _unrecorded[key] = rec = fresh;
      }
    }
    return (answer: answerFromRecord(rec), deposit: rec.deposit);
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
