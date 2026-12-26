/// What a wallet answers a paired app (CONNECT §6.3–§6.5), as pure
/// functions of its own record of each request and of its history.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'connector.dart';
import 'ffi/zeconnect_ffi.dart' show CheckedPayment, RequestState, TxState;
import 'state.dart' show hexOf;

/// Where the wallet's handling of one request stands. Written before the
/// answer is sent, so a status query or a restart reads what was answered.
enum RecordState {
  /// The transaction is being built, signed and broadcast; the outcome is
  /// not recorded yet. A restart that finds this answers builtUnsent.
  signing,
  declined,
  notBuilt,
  builtUnsent,
  broadcast,
}

/// What settles a doubt over a request whose signing began (§6.3, "Doubt
/// ends"), recorded before it begins.
final class SigningWindow {
  const SigningWindow({required this.from, required this.until, required this.outputs});

  /// The height the account was scanned to: a transaction signed later is
  /// mined above it.
  final int from;

  /// The height after which nothing signed for the request can be mined.
  final int until;

  /// The address and zatoshi of each output the transaction pays, change
  /// left out.
  final List<(String, int)> outputs;

  Map<String, Object> toJson() => {
        'f': from,
        'u': until,
        'o': [
          for (final (address, zat) in outputs) [address, zat]
        ],
      };

  static SigningWindow fromJson(Map<String, dynamic> j) => SigningWindow(
        from: j['f'] as int,
        until: j['u'] as int,
        outputs: [for (final o in j['o'] as List) ((o as List)[0] as String, o[1] as int)],
      );
}

/// A mined transaction of the paying account: its id in explorer byte
/// order, hex, and its block height.
typedef MinedPayment = ({String txid, int height});

final class RequestRecord {
  const RequestRecord(this.state, {this.txid, this.reason = '', this.deposit, this.window});

  final RecordState state;

  /// Lower-case hex of the transaction id in explorer byte order (§6.3);
  /// null when no transaction is known.
  final String? txid;
  final String reason;

  /// Where a swap request's deposit goes ([SWAP] §2); null for a payment
  /// request, and for a swap answered declined or not built. Written with
  /// [RecordState.signing], before the deposit is signed, so a restart can
  /// send the builtUnsent answer a swap result requires a deposit for.
  final SwapDeposit? deposit;

  /// Kept while it is not known whether a transaction was signed, or which:
  /// [settleDoubt] ends that. Null in a record written without it, whose
  /// doubt stays.
  /// A doubt settled as not built keeps it too: a transaction was perhaps
  /// signed.
  final SigningWindow? window;

  /// The request ended and no transaction was signed for it: the only records
  /// [RequestRecords.dropOldUnsigned] drops.
  bool get neverSigned =>
      (state == RecordState.declined || state == RecordState.notBuilt) &&
      txid == null &&
      deposit == null &&
      window == null;

  /// Signing began and no transaction id is known.
  bool get inDoubt =>
      state == RecordState.signing || (state == RecordState.builtUnsent && txidBytes(txid) == null);

  Map<String, Object?> toJson() => {
        's': state.name,
        if (txid != null) 't': txid,
        if (reason.isNotEmpty) 'r': reason,
        if (deposit case final d?)
          'd': {
            'p': d.provider,
            'a': d.depositAddress,
            if (d.depositMemo.isNotEmpty) 'm': d.depositMemo,
            if (d.reference.isNotEmpty) 'f': d.reference,
            if (d.quoted.isNotEmpty) 'q': d.quoted,
          },
        if (window case final w?) 'w': w.toJson(),
      };

  static RequestRecord fromJson(Map<String, dynamic> j) => RequestRecord(
        RecordState.values.byName(j['s'] as String),
        txid: j['t'] as String?,
        reason: (j['r'] as String?) ?? '',
        deposit: switch (j['d']) {
          null => null,
          final Map<String, dynamic> d => SwapDeposit(
              provider: d['p'] as String,
              depositAddress: d['a'] as String,
              depositMemo: (d['m'] as String?) ?? '',
              reference: (d['f'] as String?) ?? '',
              quoted: (d['q'] as String?) ?? '',
            ),
          _ => throw const FormatException('records: deposit'),
        },
        window: j['w'] == null ? null : SigningWindow.fromJson(j['w'] as Map<String, dynamic>),
      );
}

/// Every request the wallet decided on, by request id hex. One blob, one
/// store write.
final class RequestRecords {
  RequestRecords([Map<String, RequestRecord>? byId]) : byId = byId ?? {};

  final Map<String, RequestRecord> byId;

  RequestRecord? operator [](Uint8List requestId) => byId[hexOf(requestId)];

  /// The [RequestRecord.neverSigned] records kept, the latest decided. A
  /// session remembers the last 1024 request ids it received (CONNECT §6.2
  /// rule 11) and holds at most 1024 undecided (rule 12), so of 2048 requests
  /// decided after another at least 1024 also arrived after it: a request
  /// whose record is dropped is one the session no longer remembers. A status
  /// query about it is then answered unknown, which tells the app what the
  /// record did: this wallet never pays it (§6.4).
  static const unsignedKept = 2048;

  /// Drops the oldest [RequestRecord.neverSigned] records past
  /// [unsignedKept], but none whose request [pending] says still waits for its
  /// result: that one is answered from its record.
  void dropOldUnsigned({required bool Function(String idHex) pending}) {
    final unsigned = [
      for (final e in byId.entries)
        if (e.value.neverSigned) e.key,
    ];
    if (unsigned.length <= unsignedKept) return;
    unsigned.take(unsigned.length - unsignedKept).where((id) => !pending(id)).toList().forEach(byId.remove);
  }

  String encode() => jsonEncode({
        'v': 1,
        'r': {for (final e in byId.entries) e.key: e.value.toJson()},
      });

  /// Throws [FormatException] for anything but a version 1 blob. The
  /// exception carries no part of [text].
  static RequestRecords decode(String text) {
    try {
      final j = jsonDecode(text) as Map<String, dynamic>;
      if (j['v'] != 1) throw const FormatException('records version');
      final r = j['r'] as Map<String, dynamic>;
      return RequestRecords({
        for (final e in r.entries)
          e.key: RequestRecord.fromJson(e.value as Map<String, dynamic>),
      });
    } on FormatException catch (e) {
      // Only this decoder's own refusals, which carry no input, keep their
      // message; a parser's names the text it read.
      if (e.source == null && e.offset == null) rethrow;
      throw const FormatException('records: not readable');
    } on Object {
      throw const FormatException('records: not readable');
    }
  }
}

/// What a request asks for in all, in zatoshi.
int requestTotalZat(List<CheckedPayment> payments) =>
    payments.fold(0, (s, p) => s + p.amountZat);

final _hex64 = RegExp(r'^[0-9a-fA-F]{64}$');

/// The 32 bytes of [hex] in the order written, or null when [hex] is not 64
/// hex digits or is all zero. [hex] is in explorer byte order (a txid's
/// usual display form), which is the order the app is sent (§6.3).
Uint8List? txidBytes(String? hex) {
  if (hex == null || !_hex64.hasMatch(hex)) return null;
  final out = Uint8List(32);
  for (var i = 0; i < 32; i++) {
    out[i] = int.parse(hex.substring(2 * i, 2 * i + 2), radix: 16);
  }
  if (out.every((b) => b == 0)) return null;
  return out;
}

/// Why the outputs the wallet's own ZIP 321 reader made of a request differ
/// from the payments the core checked, or null when they are the same
/// payments (§6.2 rule 9: each address its amount, one output per payment).
/// Compared as multisets: order carries no meaning in a ZIP 321 request.
///
/// [memos] holds the memo text the wallet will send with each of [read], in
/// that order, null for none: each payee must get the memo the review shows
/// (§6.2 rule 13). Texts that make the same ZIP 302 memo are equal: null and
/// an empty text, and a text with and without the zero bytes that pad it.
/// Without [memos] they are not compared: only for a wallet that sends the
/// memos of [requested] themselves. Throws [ArgumentError] when the lists
/// differ in length.
String? outputsMismatch(
  List<CheckedPayment> requested,
  List<(String, BigInt)> read, {
  List<String?>? memos,
}) {
  if (memos != null && memos.length != read.length) {
    throw ArgumentError.value(memos.length, 'memos', 'one for each output read');
  }
  if (requested.length != read.length) {
    return 'The wallet reads ${read.length} payments in this request, '
        'the app sent ${requested.length}.';
  }
  final want = <(String, String), List<String>>{};
  for (final p in requested) {
    (want[(p.address, '${p.amountZat}')] ??= []).add(_memoText(p.memo));
  }
  var memo = false;
  for (final (i, (address, zat)) in read.indexed) {
    final left = want[(address, '$zat')] ?? const [];
    if (left.isEmpty) return 'The wallet reads a payment the app did not send.';
    if (memos == null) {
      left.removeLast();
    } else if (!left.remove(_memoText(memos[i]))) {
      left.removeLast();
      memo = true;
    }
  }
  return memo ? 'The wallet reads another memo than the app sent.' : null;
}

/// [memo] without the zero bytes that pad a ZIP 302 memo; empty for none.
String _memoText(String? memo) => (memo ?? '').replaceFirst(RegExp('\u0000+\$'), '');

/// How a send ended, in the terms the answer depends on.
enum SendEnd {
  /// The transaction was handed to the network.
  broadcast,

  /// Stored and signed, not known to have reached the network.
  storedNotSent,

  /// Stopped before any transaction was stored or signed.
  beforeSigning,
}

/// The §6.3 answer for a send that ended as [end]. [txid] is in explorer
/// byte order.
///
/// A broadcast whose txid cannot be read is answered builtUnsent with no
/// txid: the app can neither record it as sent nor look for it, and must
/// not ask again.
Answer answerForSend(SendEnd end, {String? txid, String reason = ''}) {
  final bytes = txidBytes(txid);
  switch (end) {
    case SendEnd.broadcast:
      if (bytes == null) {
        return const BuiltUnsent(
          reason: 'broadcast, but the transaction id was not readable',
        );
      }
      return Broadcast(bytes);
    case SendEnd.storedNotSent:
      return BuiltUnsent(txid: bytes, reason: clipReason(reason));
    case SendEnd.beforeSigning:
      return NotBuilt(clipReason(reason));
  }
}

/// What is recorded for [answer] before it is sent. [deposit] is the swap
/// deposit sent with a built answer; null otherwise. [window] is kept only
/// with a built answer that names no transaction.
RequestRecord recordFor(Answer answer, {SwapDeposit? deposit, SigningWindow? window}) => switch (answer) {
      Broadcast(:final txid) =>
        RequestRecord(RecordState.broadcast, txid: hexOf(txid), deposit: deposit),
      Declined(:final reason) => RequestRecord(RecordState.declined, reason: reason),
      NotBuilt(:final reason) => RequestRecord(RecordState.notBuilt, reason: reason),
      BuiltUnsent(:final txid, :final reason) => RequestRecord(
          RecordState.builtUnsent,
          txid: txid == null ? null : hexOf(txid),
          reason: reason,
          deposit: deposit,
          window: txid == null ? window : null,
        ),
    };

/// The answer a restart sends for a request still queued whose record says
/// [rec]: the recorded answer, or builtUnsent when signing had started and
/// nothing after it was recorded (§6.3, in doubt).
Answer answerFromRecord(RequestRecord rec) => switch (rec.state) {
      RecordState.signing => const BuiltUnsent(
          reason: 'The wallet stopped while sending; check its activity',
        ),
      RecordState.declined => Declined(rec.reason),
      RecordState.notBuilt => NotBuilt(rec.reason),
      RecordState.builtUnsent => BuiltUnsent(txid: txidBytes(rec.txid), reason: rec.reason),
      RecordState.broadcast => txidBytes(rec.txid) == null
          ? const BuiltUnsent(reason: 'recorded broadcast without a txid')
          : Broadcast(txidBytes(rec.txid)!),
    };

final _assetAmount = RegExp(r'^(?=.*[1-9])(0|[1-9][0-9]*)(\.[0-9]+)?$');

/// Why [d] cannot travel with a built swap answer, or null when it can
/// (SWAP §2: provider 1..=64 bytes, deposit address 1..=128, memo and
/// reference 0..=128, each printable ASCII `0x21..=0x7E`; quoted a decimal
/// amount above zero of at most 40 characters, or empty).
String? swapDepositProblem(SwapDeposit d) {
  bool ok(String s, int min, int max) =>
      s.length >= min && s.length <= max && s.codeUnits.every((c) => c >= 0x21 && c <= 0x7E);
  if (!ok(d.provider, 1, 64)) return 'The swap provider name cannot be reported to the app.';
  if (!ok(d.depositAddress, 1, 128)) return 'The deposit address cannot be reported to the app.';
  if (!ok(d.depositMemo, 0, 128)) return 'The deposit memo cannot be reported to the app.';
  if (!ok(d.reference, 0, 128)) return 'The swap reference cannot be reported to the app.';
  if (d.quoted.isNotEmpty && !(d.quoted.length <= 40 && _assetAmount.hasMatch(d.quoted))) {
    return 'The quoted amount cannot be reported to the app.';
  }
  return null;
}

/// One transaction in the paying account's history, keyed elsewhere by its
/// id in explorer byte order (lower-case hex).
final class HistoryTx {
  const HistoryTx({
    required this.minedHeight,
    required this.expired,
    required this.balanceDelta,
  });

  /// Block height; 0 while unmined.
  final int minedHeight;
  final bool expired;

  /// What the transaction added to the account, less what it spent.
  final int balanceDelta;
}

/// [rec] as it stands once its doubt is settled (§6.3, "Doubt ends"), or
/// [rec] itself while it cannot be: it is not in doubt, it holds no
/// [SigningWindow], or the account is not yet scanned past the window's end.
///
/// [scannedTo] gives the height up to which the account is scanned with no
/// block left out. [paying] gives the account's mined transactions that pay
/// every one of the outputs it is handed. One mined at or below the window's
/// start, or [claimed] by another request's record, is not this request's.
/// Found, the record becomes broadcast with that id; else not built.
Future<RequestRecord> settleDoubt(
  RequestRecord rec, {
  required Future<int> Function() scannedTo,
  required Future<List<MinedPayment>> Function(List<(String, int)> outputs) paying,
  required bool Function(String txid) claimed,
}) async {
  final w = rec.window;
  if (!rec.inDoubt || w == null || await scannedTo() <= w.until) return rec;
  final found = [
    for (final t in await paying(w.outputs))
      if (t.height > w.from && txidBytes(t.txid) != null && !claimed(t.txid.toLowerCase())) t,
  ]..sort((a, b) => a.height.compareTo(b.height));
  return found.isEmpty
      ? RequestRecord(RecordState.notBuilt, window: w)
      : RequestRecord(RecordState.broadcast, txid: found.first.txid.toLowerCase(), deposit: rec.deposit);
}

/// §6.4 from the wallet's record and history. [history] is read only when
/// the record names a transaction; it throws when the history cannot be
/// read, and the connector then answers in doubt.
Future<RequestReport> requestReport(
  RequestRecord? rec,
  Future<Map<String, HistoryTx>> Function() history,
) async {
  if (rec == null) return const RequestReport(RequestState.unknown);
  switch (rec.state) {
    case RecordState.declined:
      return const RequestReport(RequestState.declined);
    case RecordState.notBuilt:
      return const RequestReport(RequestState.notBuilt);
    case RecordState.signing:
      return RequestReport.inDoubt(deposit: rec.deposit);
    case RecordState.builtUnsent:
    case RecordState.broadcast:
      final id = txidBytes(rec.txid);
      final deposit = rec.deposit;
      if (id == null) return RequestReport.inDoubt(deposit: deposit);
      final tx = (await history())[rec.txid!.toLowerCase()];
      if (tx == null) return RequestReport(RequestState.builtUnsent, txid: id, deposit: deposit);
      if (tx.minedHeight > 0) {
        return RequestReport(RequestState.mined, txid: id, height: tx.minedHeight, deposit: deposit);
      }
      if (tx.expired) return RequestReport(RequestState.expired, txid: id, deposit: deposit);
      // A wallet's history holds a transaction it built whether or not the
      // broadcast landed: only a recorded broadcast is reported as one.
      return rec.state == RecordState.broadcast
          ? RequestReport(RequestState.broadcast, txid: id, deposit: deposit)
          : RequestReport(RequestState.builtUnsent, txid: id, deposit: deposit);
  }
}

/// §6.5 for [txids] (explorer byte order). Unread for every txid unless the
/// wallet has scanned to the chain tip: absent is said only of a history
/// read whole.
List<TxReport> txReports(
  List<Uint8List> txids, {
  required bool fullyScanned,
  required Map<String, HistoryTx> history,
}) {
  if (!fullyScanned) return [for (final _ in txids) TxReport.unread];
  return [
    for (final id in txids)
      switch (history[hexOf(id)]) {
        null => const TxReport(TxState.absent),
        final tx when tx.minedHeight > 0 => TxReport(
            TxState.mined,
            height: tx.minedHeight,
            receivedZat: tx.balanceDelta > 0 ? tx.balanceDelta : 0,
          ),
        final tx => TxReport(
            tx.expired ? TxState.expired : TxState.waiting,
            receivedZat: tx.balanceDelta > 0 ? tx.balanceDelta : 0,
          ),
      },
  ];
}

/// Whether [c] is a character CONNECT §6.2 rule 8 bars from text a party
/// shows wherever it stands (core `check_shown_text`): one that breaks,
/// reorders or hides text.
bool _barredFromShownText(int c) =>
    c <= 0x1F ||
    (c >= 0x7F && c <= 0x9F) ||
    c == 0xAD ||
    c == 0x34F ||
    (c >= 0x115F && c <= 0x1160) ||
    (c >= 0x17B4 && c <= 0x17B5) ||
    c == 0x180E ||
    c == 0x200B ||
    (c >= 0x2028 && c <= 0x202E) ||
    (c >= 0x2060 && c <= 0x206F) ||
    c == 0x3164 ||
    c == 0xFEFF ||
    c == 0xFFA0 ||
    (c >= 0xFFF0 && c <= 0xFFFB) ||
    (c >= 0x1BCA0 && c <= 0x1BCA3) ||
    (c >= 0x1D173 && c <= 0x1D17A) ||
    (c >= 0xE0000 && c <= 0xE00FF) ||
    (c >= 0xE01F0 && c <= 0xE0FFF);

bool _variationSelector(int c) =>
    (c >= 0x180B && c <= 0x180D) ||
    c == 0x180F ||
    (c >= 0xFE00 && c <= 0xFE0F) ||
    (c >= 0xE0100 && c <= 0xE01EF);

/// Whether [base] is one of the bases rule 8 lists for the variation selector
/// [selector].
bool _varies(int base, int selector) {
  if (selector <= 0x180F) return base >= 0x1820 && base <= 0x18AA;
  if (selector <= 0xFE0F) {
    return base == 0x23 ||
        base == 0x2A ||
        (base >= 0x30 && base <= 0x39) ||
        base == 0xA9 ||
        base == 0xAE ||
        (base >= 0x1000 && !_blank(base) && !_variationSelector(base));
  }
  return (base >= 0x3400 && base <= 0x4DBF) ||
      (base >= 0x4E00 && base <= 0x9FFF) ||
      (base >= 0xFA0E && base <= 0xFA29) ||
      (base >= 0x20000 && base <= 0x3FFFF);
}

/// The characters of rule 8 that draw nothing, from U+1000 on.
bool _blank(int c) =>
    c == 0x1680 ||
    (c >= 0x2000 && c <= 0x200A) ||
    (c >= 0x200C && c <= 0x200F) ||
    c == 0x202F ||
    c == 0x205F ||
    c == 0x2800 ||
    c == 0x3000;

/// [s] as a §6.3 reason: every character rule 8 bars from shown text, a
/// variation selector without its base among them, becomes a space (the core
/// refuses a result carrying one), then the text is cut to 200 bytes of UTF-8
/// on a character boundary.
String clipReason(String s) {
  final shown = <int>[];
  for (final c in s.runes) {
    final barred =
        _barredFromShownText(c) || (_variationSelector(c) && !(shown.isNotEmpty && _varies(shown.last, c)));
    shown.add(barred ? 0x20 : c);
  }
  s = String.fromCharCodes(shown);
  final b = utf8.encode(s);
  if (b.length <= 200) return s;
  var n = 200;
  while (n > 0 && (b[n] & 0xC0) == 0x80) {
    n--;
  }
  return utf8.decode(b.sublist(0, n));
}
