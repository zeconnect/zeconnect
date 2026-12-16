/// What the connector persists, as one blob written in one store call.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'ffi/zeconnect_ffi.dart';

/// Where the connector's state lives. The blob holds every session secret:
/// store it only in Keychain (iOS) or Keystore-wrapped (Android) storage.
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
  StoredFrame(this.relay, this.id, this.frame);
  final String relay;
  final Uint8List id;
  final Uint8List frame;

  Map<String, Object> toJson() =>
      {'relay': relay, 'id': base64Encode(id), 'frame': base64Encode(frame)};

  static StoredFrame fromJson(Map<String, dynamic> j) => StoredFrame(
        j['relay'] as String,
        base64Decode(j['id'] as String),
        base64Decode(j['frame'] as String),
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

/// A payment request that passed every §6.2 rule in the core, waiting for
/// the person's decision on the wallet's own approval screen.
class IncomingRequest {
  IncomingRequest(this.requestId, this.uri, this.payments);

  final Uint8List requestId;

  /// The ZIP 321 URI as received; carries memos, if any.
  final String uri;

  /// Every payee, to be paid in one transaction or not at all, each to its
  /// exact amount (§6.2 rules 4 and 9). A payee's `label` is the app's name
  /// for them, unverified: show it beside the address, never instead of it.
  final List<CheckedPayment> payments;

  String get requestIdHex => hexOf(requestId);

  Map<String, Object> toJson() => {
        'id': base64Encode(requestId),
        'uri': uri,
        'payments': [
          for (final p in payments) {'address': p.address, 'amountZat': p.amountZat, 'label': p.label}
        ],
      };

  static IncomingRequest fromJson(Map<String, dynamic> j) => IncomingRequest(
        base64Decode(j['id'] as String),
        j['uri'] as String,
        [
          for (final p in j['payments'] as List)
            CheckedPayment(
              address: (p as Map<String, dynamic>)['address'] as String,
              amountZat: p['amountZat'] as int,
              label: p['label'] as String?,
            )
        ],
      );
}

/// A swap payment request (SWAP §2) that passed every rule in the core,
/// waiting for the person's decision.
class IncomingSwapRequest {
  IncomingSwapRequest(this.requestId, this.payment);

  final Uint8List requestId;

  /// Send exactly `zat` to a swap that pays `recipient` in `asset`, a
  /// CAIP-19 asset type naming its chain. `label` is the app's name for the
  /// recipient, unverified.
  final SwapPaymentSpec payment;

  String get requestIdHex => hexOf(requestId);

  Map<String, Object> toJson() => {
        'id': base64Encode(requestId),
        'zat': payment.zat,
        'asset': payment.asset,
        'recipient': payment.recipient,
        'label': payment.label,
      };

  static IncomingSwapRequest fromJson(Map<String, dynamic> j) => IncomingSwapRequest(
        base64Decode(j['id'] as String),
        SwapPaymentSpec(
          zat: j['zat'] as int,
          asset: j['asset'] as String,
          recipient: j['recipient'] as String,
          label: j['label'] as String,
        ),
      );
}

/// The persisted blob: UTF-8 JSON. Version 2 adds [deletes], version 3
/// [swapRequests], version 4 [routes]; an older blob is read with none. A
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
  })  : routes = routes ?? [],
        inbox = inbox ?? [],
        outbox = outbox ?? [],
        requests = requests ?? [],
        deletes = deletes ?? [],
        swapRequests = swapRequests ?? [];

  static const version = 4;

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
      }));

  /// Throws [FormatException] for anything but a version 1 to 4 blob. The
  /// exception carries no part of [bytes].
  static WalletState decode(Uint8List bytes) {
    try {
      final j = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
      final v = j['v'];
      if (v != 1 && v != 2 && v != 3 && v != version) throw const FormatException('state version');
      final s = j['session'] as String?;
      final routes = <MailboxRoute>[];
      for (final r in (v as int) < 4 ? const [] : j['routes'] as List) {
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
