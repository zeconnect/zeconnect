/// Client for the mailbox directory over Oblivious HTTP (docs/CONNECT.md
/// §3, §3.1; gateway answers in mailbox/src/lib.rs `handle_http`).
library;

import 'dart:typed_data';

import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:http/http.dart' as http;

import 'ffi/zeconnect_ffi.dart';

/// Every frame on the wire is exactly this many bytes (§3).
const int frameLen = 4096;

/// Every encapsulated answer is exactly this many bytes (§3.1).
const int encResponseLen = 4208;

/// The gateway's well-known path on the directory (§3.1, RFC 9540 §5).
const String gatewayPath = '/.well-known/ohttp-gateway';

class MailboxException implements Exception {
  MailboxException(this.status, this.what);

  /// HTTP status of the mailbox answer, or 0 when no mailbox answer arrived
  /// (no connection, a redirect, an answer that was not an encapsulated
  /// response, or one that did not open: §3.1 treats these as a lost answer).
  final int status;
  final String what;

  /// A PUT refused because other bytes hold its id (§3): the frame can
  /// never be stored, however often it is sent.
  bool get idTaken => status == 409;

  @override
  String toString() => 'mailbox $what failed ($status)';
}

/// The wallet's own Oblivious HTTP relay, as [relay] without a trailing `/`:
/// an https URL (http too outside release builds) with a host and no
/// userinfo, query or fragment. Anything else is an [ArgumentError].
String checkOwnRelay(String relay) {
  final u = Uri.tryParse(relay);
  final ok = u != null &&
      (u.scheme == 'https' || (!kReleaseMode && u.scheme == 'http')) &&
      u.host.isNotEmpty &&
      !relay.contains(RegExp(r'[@?#\\\s]'));
  if (!ok) throw ArgumentError.value(relay, 'ohttpRelay', 'must be an https URL of a relay');
  return relay.endsWith('/') ? relay.substring(0, relay.length - 1) : relay;
}

/// Mailbox operations for one route. The gateway's key configuration is
/// fetched once, with GET on the URL operations go to, and used only when
/// its hash is the route's `keysHash`; each operation is then POSTed to the
/// client's own relay ([ohttpRelay]) at `{ohttpRelay}/{relay}`, or without
/// one to the route's `ohttpRelay`, as `message/ohttp-req`. The route's relay
/// is never used in place of an own relay that fails (§3.1).
class Mailbox {
  Mailbox(this.route, {http.Client? client, String? ohttpRelay})
      : _client = client ?? http.Client(),
        _target = Uri.parse(ohttpRelay == null ? route.ohttpRelay : '${checkOwnRelay(ohttpRelay)}/${route.relay}');

  final MailboxRoute route;
  final Uri _target;
  final http.Client _client;
  Uint8List? _keys;
  Future<Uint8List>? _fetchingKeys;

  static const _timeout = Duration(seconds: 15);

  /// The gateway's keys, fetched once: operations that start together share
  /// one GET, and one that failed is tried again by the next operation.
  Future<Uint8List> _gatewayKeys(String what) async =>
      _keys ?? await (_fetchingKeys ??= _fetchKeys(what).whenComplete(() => _fetchingKeys = null));

  Future<Uint8List> _fetchKeys(String what) async {
    final r = await _exchange(
        http.Request('GET', _target)..headers['Accept'] = 'application/ohttp-keys', maxKeysLen, '$what keys');
    if (r.statusCode != 200) throw MailboxException(0, '$what keys');
    // Only the configuration the offer pins is used (§3.1). A body of
    // another type is an error page, not another configuration.
    final keys = r.bodyBytes;
    if (!_equal(ohttpKeysHash(OhttpBytes(bytes: keys)).bytes, route.keysHash)) {
      final type = (r.headers['content-type'] ?? '').split(';').first.trim().toLowerCase();
      throw MailboxException(0, type == 'application/ohttp-keys' ? '$what keys do not match the offer' : '$what keys');
    }
    return _keys = keys;
  }

  /// Sends [request] through the wallet's client. Whatever the client throws
  /// is a lost answer, of any type (an exception, or a plain value such as a
  /// String from a native bridge), except an [Error]: that is a defect in the
  /// program and is passed on as it is.
  Future<http.Response> _exchange(http.Request request, int cap, String what) async {
    try {
      return await sendCapped(_client, request, cap).timeout(_timeout);
    } on Error {
      rethrow;
    } on Object {
      throw MailboxException(0, what);
    }
  }

  Future<MailboxAnswer> _call(MailboxOp op, Uint8List id, Uint8List frame, String what) async {
    if (id.length != 16) {
      throw ArgumentError.value(id.length, 'id', 'mailbox id must be 16 bytes');
    }
    final keys = await _gatewayKeys(what);
    final req = OhttpRequest.create(MailboxCall(keys: keys, keysHash: route.keysHash, op: op, id: id, frame: frame));
    final r = await _exchange(
        http.Request('POST', _target)
          ..headers['Content-Type'] = 'message/ohttp-req'
          ..bodyBytes = req.body().bytes,
        encapsulatedAnswerLen,
        what);
    // Whatever the relay's status, only an answer that opens under this
    // request's key is a mailbox answer (§3.1); anything else is lost.
    try {
      return req.open(OhttpBytes(bytes: r.bodyBytes));
    } on ConnectErrorException {
      throw MailboxException(0, what);
    }
  }

  /// Stores [frame] at [id]. A 409 means the id already holds a frame
  /// (CONNECT §3): it is read back, and the PUT is reported as stored when
  /// the id holds these bytes (an earlier attempt landed) or none (already
  /// read and deleted). Other bytes there are another sender's, and refused.
  Future<void> put(Uint8List id, Uint8List frame) async {
    if (frame.length != frameLen) {
      throw ArgumentError.value(frame.length, 'frame', 'must be $frameLen bytes');
    }
    final a = await _call(MailboxOp.put, id, frame, 'PUT');
    if (a.status == 201) return;
    if (a.status == 409) {
      final held = await get(id);
      if (held == null || _equal(held, frame)) return;
      throw MailboxException(409, 'PUT another frame holds this id');
    }
    throw MailboxException(a.status, 'PUT');
  }

  /// Fetches the frame at [id], which stays at the mailbox until [delete];
  /// null when there is none.
  Future<Uint8List?> get(Uint8List id) async {
    final a = await _call(MailboxOp.get_, id, Uint8List(0), 'GET');
    if (a.status == 404) return null;
    if (a.status != 200) throw MailboxException(a.status, 'GET');
    if (a.body.length != frameLen) throw MailboxException(200, 'GET length');
    return a.body;
  }

  /// Removes the frame at [id]. Call it only once the frame is stored
  /// durably or the session has consumed it (§3). Idempotent: the directory
  /// answers 204 whether or not the id held a frame; a 404 is taken as gone.
  Future<void> delete(Uint8List id) async {
    final a = await _call(MailboxOp.delete, id, Uint8List(0), 'DELETE');
    if (a.status == 204 || a.status == 404) return;
    throw MailboxException(a.status, 'DELETE');
  }

  void close() => _client.close();
}

bool _equal(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

/// Largest gateway key configuration read (`MAX_KEYS_LEN`,
/// zeconnect core/src/ohttp.rs) and the one length of an encapsulated
/// answer (CONNECT §3.1: 32 + 4160 + 16).
const maxKeysLen = 8192;
const encapsulatedAnswerLen = 4208;

/// Whether [a] and [b] name one resource: an empty path is `/`.
bool _sameUrl(Uri a, Uri b) {
  String path(Uri u) => u.path.isEmpty ? '/' : u.path;
  return a.scheme == b.scheme && a.host == b.host && a.port == b.port && path(a) == path(b) && a.query == b.query;
}

/// Sends [request] and reads at most [cap] bytes of the answer. A longer
/// body is cut off and read as empty, which neither a pinned key hash nor
/// an encapsulated answer matches. Redirects are not followed: a 3xx, or an
/// answer whose final URL is not the request's (a [client] that followed one
/// by itself), throws [http.ClientException] and its body is not read.
Future<http.Response> sendCapped(http.Client client, http.BaseRequest request, int cap) async {
  request.followRedirects = false;
  final s = await client.send(request);
  final elsewhere = s is http.BaseResponseWithUrl && !_sameUrl((s as http.BaseResponseWithUrl).url, request.url);
  if (elsewhere || (s.statusCode >= 300 && s.statusCode < 400)) {
    s.stream.listen(null, onError: (_) {}).cancel().ignore();
    throw http.ClientException('redirected', request.url);
  }
  final b = BytesBuilder(copy: false);
  var over = false;
  await for (final chunk in s.stream) {
    if (b.length + chunk.length > cap) {
      over = true;
      break;
    }
    b.add(chunk);
  }
  return http.Response.bytes(over ? const <int>[] : b.takeBytes(), s.statusCode,
      request: s.request, headers: s.headers);
}
