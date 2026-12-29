/// What the connector persists, as one blob written in one store call.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'ffi/zeconnect_ffi.dart';

/// Where the connector's state lives. The blob holds every session secret:
/// store it only in Keychain (iOS) or Keystore-wrapped (Android) storage.
///
/// It must stay on this device: no backup, device transfer or synced
/// keychain may copy it, and one session never runs from two copies. An
/// older copy brought back encrypts another message under a
/// ChaCha20-Poly1305 key and nonce already used (CONNECT §3). On iOS use a
/// `ThisDeviceOnly` Keychain item that is not synchronizable; on Android
/// exclude the storage from backup and device transfer in the manifest.
///
/// [write] replaces the whole blob atomically; the connector relies on that
/// to keep the session, the fetched-frame inbox, the outbox, the pending
/// mailbox deletes and the request queue consistent with one another.
abstract class WalletStore {
  Future<Uint8List?> read();
  Future<void> write(Uint8List bytes);
  Future<void> delete();
}

/// In-memory store, for tests and previews only.
class MemoryWalletStore implements WalletStore {
  Uint8List? bytes;

  /// Number of completed writes.
  int writes = 0;

  @override
  Future<Uint8List?> read() async => bytes;

  @override
  Future<void> write(Uint8List b) async {
    bytes = Uint8List.fromList(b);
    writes++;
  }

  @override
  Future<void> delete() async => bytes = null;
}

String hexOf(Uint8List b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// A frame and the mailbox it was fetched from or is going to.
class StoredFrame {
  StoredFrame(this.relay, this.id, this.frame, {this.confirmsPairing = false});
  final String relay;
  final Uint8List id;
  final Uint8List frame;

  /// A PairingConfirmed (§6.7): no frame of the session is read while it
  /// waits to be sent.
  final bool confirmsPairing;

  Map<String, Object> toJson() => {
        'relay': relay,
        'id': base64Encode(id),
        'frame': base64Encode(frame),
        if (confirmsPairing) 'confirmsPairing': true,
      };

  static StoredFrame fromJson(Map<String, dynamic> j) => StoredFrame(
        j['relay'] as String,
        base64Decode(j['id'] as String),
        base64Decode(j['frame'] as String),
        confirmsPairing: j['confirmsPairing'] == true,
      );
}

/// A mailbox frame held here (in the inbox, or already consumed) whose copy
/// at the mailbox is still to be deleted (§3).
class MailboxRef {
  MailboxRef(this.relay, this.id);
  final String relay;
  final Uint8List id;

  Map<String, Object> toJson() => {'relay': relay, 'id': base64Encode(id)};

  static MailboxRef fromJson(Map<String, dynamic> j) =>
      MailboxRef(j['relay'] as String, base64Decode(j['id'] as String));
}

/// What a payment request and a swap payment request share: the id, and how
/// far the request has come (§6.7).
sealed class PendingRequest {
  PendingRequest(this.requestId, {required this.withdrawn, required this.signing});

  final Uint8List requestId;

  /// The app took the request back before signing began (§6.7).
  final bool withdrawn;

  /// The request passed [WalletConnector.markSigning]: a transaction for it
  /// may have been signed. Neither its end time nor a withdrawal changes it
  /// any more.
  final bool signing;

  /// Unix seconds after which it is not offered or signed; 0 for none, from
  /// an app paired with a wallet that did not declare `lifecycle`.
  int get expires;

  /// This request with [withdrawn] or [signing] set.
  PendingRequest marked({bool? withdrawn, bool? signing});

  String get requestIdHex => hexOf(requestId);
}

/// A payment request that passed every §6.2 rule in the core, waiting for
/// the person's decision on the wallet's own approval screen.
final class IncomingRequest extends PendingRequest {
  IncomingRequest(
    super.requestId,
    this.uri,
    this.payments, {
    this.expires = 0,
    super.withdrawn = false,
    super.signing = false,
    this.complete = true,
  });

  /// The ZIP 321 URI as received; carries memos and messages, if any.
  final String uri;

  /// Every payee, to be paid in one transaction or not at all, each to its
  /// exact amount (§6.2 rules 4 and 9). A payee's `label` is the app's name
  /// for them, unverified: show it beside the address, never instead of it.
  /// Show the whole `memo` and `message` of each, and that a `transparent`
  /// one is public on the chain (rule 13).
  final List<CheckedPayment> payments;

  @override
  final int expires;

  /// False for a request restored from a blob that kept no memo or message
  /// though its [uri] carries one: it cannot be shown whole, so it is never
  /// offered (§6.2 rule 13).
  final bool complete;

  @override
  IncomingRequest marked({bool? withdrawn, bool? signing}) => IncomingRequest(
        requestId,
        uri,
        payments,
        expires: expires,
        withdrawn: withdrawn ?? this.withdrawn,
        signing: signing ?? this.signing,
        complete: complete,
      );

  Map<String, Object> toJson() => {
        'id': base64Encode(requestId),
        'uri': uri,
        'payments': [
          for (final p in payments)
            {
              'address': p.address,
              'amountZat': p.amountZat,
              'label': p.label,
              'memo': p.memo,
              'message': p.message,
              'transparent': p.transparent,
            }
        ],
        'expires': expires,
        'withdrawn': withdrawn,
        'signing': signing,
        'complete': complete,
      };

  static final _shownParam = RegExp(r'[?&](memo|message)(\.[0-9]+)?=', caseSensitive: false);

  static IncomingRequest fromJson(Map<String, dynamic> j) {
    final uri = j['uri'] as String;
    return IncomingRequest(
      base64Decode(j['id'] as String),
      uri,
      [
        for (final p in j['payments'] as List)
          CheckedPayment(
            address: (p as Map<String, dynamic>)['address'] as String,
            amountZat: p['amountZat'] as int,
            label: p['label'] as String?,
            memo: p['memo'] as String?,
            message: p['message'] as String?,
            transparent: p['transparent'] as bool? ?? false,
          )
      ],
      expires: j['expires'] as int? ?? 0,
      withdrawn: j['withdrawn'] as bool? ?? false,
      signing: j['signing'] as bool? ?? false,
      complete: j['complete'] as bool? ?? !_shownParam.hasMatch(uri),
    );
  }
}

/// A swap payment request (SWAP §2) that passed every rule in the core when
/// it arrived, waiting for the person's decision.
final class IncomingSwapRequest extends PendingRequest {
  IncomingSwapRequest(
    super.requestId,
    this.payment, {
    this.refused = false,
    super.withdrawn = false,
    super.signing = false,
  });

  /// Restored, and the core's rules now refuse it: it must not be offered
  /// for approval. The connector answers it from the wallet's record
  /// ([RecordedAnswerHandler]) unless that record shows a deposit built and
  /// not where it went. Not stored: every restore checks again.
  final bool refused;

  /// Send exactly `zat` to a swap that pays `recipient` in `asset`, a
  /// CAIP-19 asset type naming its chain. `label` is the app's name for the
  /// recipient and `owed` the app's figure for the debt, in units of `asset`:
  /// both unverified, shown as the app's.
  final SwapPaymentSpec payment;

  @override
  int get expires => payment.expires;

  @override
  IncomingSwapRequest marked({bool? withdrawn, bool? signing}) => IncomingSwapRequest(
        requestId,
        payment,
        refused: refused,
        withdrawn: withdrawn ?? this.withdrawn,
        signing: signing ?? this.signing,
      );

  Map<String, Object> toJson() => {
        'id': base64Encode(requestId),
        'zat': payment.zat,
        'asset': payment.asset,
        'recipient': payment.recipient,
        'label': payment.label,
        'expires': payment.expires,
        'owed': payment.owed,
        'withdrawn': withdrawn,
        'signing': signing,
      };

  static IncomingSwapRequest fromJson(Map<String, dynamic> j) => IncomingSwapRequest(
        base64Decode(j['id'] as String),
        SwapPaymentSpec(
          zat: j['zat'] as int,
          asset: j['asset'] as String,
          recipient: j['recipient'] as String,
          label: j['label'] as String,
          expires: j['expires'] as int? ?? 0,
          owed: j['owed'] as String? ?? '',
        ),
        withdrawn: j['withdrawn'] as bool? ?? false,
        signing: j['signing'] as bool? ?? false,
      );
}

/// An AccessRequest (ACCESS §2) naming a module the wallet supports and the
/// session does not hold, waiting for the person's choice.
class IncomingAccessRequest {
  IncomingAccessRequest(this.requestId, this.modules);

  final Uint8List requestId;

  /// Every module bit the app asked for, unknown ones included (ACCESS §2.1).
  final int modules;

  String get requestIdHex => hexOf(requestId);

  Map<String, Object> toJson() => {'id': base64Encode(requestId), 'modules': modules};

  static IncomingAccessRequest fromJson(Map<String, dynamic> j) =>
      IncomingAccessRequest(base64Decode(j['id'] as String), j['modules'] as int);
}

/// A SignInRequest (ACCESS §5) that passed every rule in the core, waiting
/// for the person's decision. Show [SignInRequest.origin] on the approval
/// screen.
class IncomingSignIn {
  IncomingSignIn(this.request);

  final SignInRequest request;

  Uint8List get queryId => request.queryId;
  String get queryIdHex => hexOf(request.queryId);

  Map<String, Object> toJson() => {
        'id': base64Encode(request.queryId),
        'origin': request.origin,
        'nonce': base64Encode(request.nonce),
        'issuedAt': request.issuedAt,
        'expires': request.expires,
        'algs': request.algs,
      };

  static IncomingSignIn fromJson(Map<String, dynamic> j) => IncomingSignIn(SignInRequest(
        queryId: base64Decode(j['id'] as String),
        origin: j['origin'] as String,
        nonce: base64Decode(j['nonce'] as String),
        issuedAt: j['issuedAt'] as int,
        expires: j['expires'] as int,
        algs: [for (final a in j['algs'] as List) a as int],
      ));
}

/// The persisted blob: UTF-8 JSON. Version 2 adds [deletes], version 3
/// [swapRequests], version 4 [routes], version 5 [accessRequests],
/// [signIns], [sessionAddress] and [pairedAt], version 6 [revoke] and, on a
/// request, its memos, messages, end time and state (§6.7); an older blob is
/// read with none. A
/// session or frame whose relay has no route is not restored (its offer
/// named no Oblivious HTTP route, CONNECT §2).
class WalletState {
  WalletState({
    this.relay,
    List<MailboxRoute>? routes,
    this.session,
    List<StoredFrame>? inbox,
    List<StoredFrame>? outbox,
    List<IncomingRequest>? requests,
    List<MailboxRef>? deletes,
    List<IncomingSwapRequest>? swapRequests,
    List<IncomingAccessRequest>? accessRequests,
    List<IncomingSignIn>? signIns,
    this.sessionAddress,
    this.pairedAt,
    this.revoke,
  })  : routes = routes ?? [],
        inbox = inbox ?? [],
        outbox = outbox ?? [],
        requests = requests ?? [],
        deletes = deletes ?? [],
        swapRequests = swapRequests ?? [],
        accessRequests = accessRequests ?? [],
        signIns = signIns ?? [];

  static const version = 6;

  /// Relay of the confirmed session.
  String? relay;

  /// Mailbox route of every relay the session and the frames name.
  final List<MailboxRoute> routes;

  /// `Session.toBytes` of the confirmed session.
  Uint8List? session;

  /// Frames fetched but not yet processed.
  final List<StoredFrame> inbox;

  /// Frames sealed but not yet stored at the mailbox.
  final List<StoredFrame> outbox;

  /// Requests received and not yet answered.
  final List<IncomingRequest> requests;

  /// Frames stored here whose mailbox copy is not yet deleted.
  final List<MailboxRef> deletes;

  /// Swap payment requests received and not yet answered.
  final List<IncomingSwapRequest> swapRequests;

  /// AccessRequests waiting for the person, oldest first.
  final List<IncomingAccessRequest> accessRequests;

  /// SignInRequests waiting for the person, oldest first.
  final List<IncomingSignIn> signIns;

  /// The address the session's AddressQueries are answered with (ACCESS
  /// §4), once the first one is.
  String? sessionAddress;

  /// Unix seconds the session was confirmed: the `since` of an `appHistory`
  /// answer (ACCESS §6). Null for a session confirmed before version 5.
  int? pairedAt;

  /// The app's Revoke, opened with frames sent before it still unread
  /// (§5.4): the session ends once they are read, and until then nothing of
  /// it is offered, signed or sent.
  StoredFrame? revoke;

  bool get isEmpty => session == null && inbox.isEmpty && outbox.isEmpty && deletes.isEmpty;

  Uint8List encode() => utf8.encode(jsonEncode({
        'v': version,
        'relay': relay,
        'routes': [
          for (final r in routes) {'relay': r.relay, 'ohttpRelay': r.ohttpRelay, 'keysHash': base64Encode(r.keysHash)}
        ],
        'session': session == null ? null : base64Encode(session!),
        'inbox': [for (final f in inbox) f.toJson()],
        'outbox': [for (final f in outbox) f.toJson()],
        'requests': [for (final r in requests) r.toJson()],
        'deletes': [for (final d in deletes) d.toJson()],
        'swapRequests': [for (final r in swapRequests) r.toJson()],
        'accessRequests': [for (final r in accessRequests) r.toJson()],
        'signIns': [for (final r in signIns) r.toJson()],
        'sessionAddress': sessionAddress,
        'pairedAt': pairedAt,
        'revoke': revoke?.toJson(),
      }));

  /// Throws [FormatException] for anything but a version 1 to 6 blob. The
  /// exception carries no part of [bytes].
  static WalletState decode(Uint8List bytes) {
    try {
      final j = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
      final v = j['v'];
      if (v is! int || v < 1 || v > version) throw const FormatException('state version');
      final s = j['session'] as String?;
      final routes = <MailboxRoute>[];
      for (final r in v < 4 ? const [] : j['routes'] as List) {
        final m = r as Map<String, dynamic>;
        final keysHash = base64Decode(m['keysHash'] as String);
        if (keysHash.length != 32) throw const FormatException('keysHash');
        routes.add(MailboxRoute(relay: m['relay'] as String, ohttpRelay: m['ohttpRelay'] as String, keysHash: keysHash));
      }
      return WalletState(
        relay: j['relay'] as String?,
        routes: routes,
        session: s == null ? null : base64Decode(s),
        inbox: [
          for (final f in j['inbox'] as List) StoredFrame.fromJson(f as Map<String, dynamic>)
        ],
        outbox: [
          for (final f in j['outbox'] as List) StoredFrame.fromJson(f as Map<String, dynamic>)
        ],
        requests: [
          for (final r in j['requests'] as List)
            IncomingRequest.fromJson(r as Map<String, dynamic>)
        ],
        deletes: v == 1
            ? []
            : [for (final d in j['deletes'] as List) MailboxRef.fromJson(d as Map<String, dynamic>)],
        swapRequests: v < 3
            ? []
            : [
                for (final r in j['swapRequests'] as List)
                  IncomingSwapRequest.fromJson(r as Map<String, dynamic>)
              ],
        accessRequests: v < 5
            ? []
            : [
                for (final r in j['accessRequests'] as List)
                  IncomingAccessRequest.fromJson(r as Map<String, dynamic>)
              ],
        signIns: v < 5
            ? []
            : [for (final r in j['signIns'] as List) IncomingSignIn.fromJson(r as Map<String, dynamic>)],
        sessionAddress: v < 5 ? null : j['sessionAddress'] as String?,
        pairedAt: v < 5 ? null : j['pairedAt'] as int?,
        revoke: v < 6 || j['revoke'] == null ? null : StoredFrame.fromJson(j['revoke'] as Map<String, dynamic>),
      );
    } on FormatException catch (e) {
      // Only this decoder's own refusals, which carry no input, keep their
      // message; a parser's names the text it read.
      if (e.source == null && e.offset == null) rethrow;
      throw const FormatException('state: not readable');
    } on Object {
      throw const FormatException('state: not readable');
    }
  }
}
