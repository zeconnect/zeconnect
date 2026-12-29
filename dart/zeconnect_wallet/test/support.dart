// Test support: the real mailbox server, the app side played through the
// same binding, and test-network addresses.
//
// Defaults assume this package sits at dart/zeconnect_wallet in the
// zeconnect tree; override with --dart-define=ZECONNECT_LIBRARY=… and
// --dart-define=ZECONNECT_MAILBOX_BIN=….
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:zeconnect_wallet/src/ffi/zeconnect_ffi.dart';
import 'package:zeconnect_wallet/src/mailbox.dart' show Mailbox, MailboxException;
import 'package:zeconnect_wallet/testing.dart' show TestApp, TestMailbox, startTestMailbox;
import 'package:zeconnect_wallet/zeconnect_wallet.dart' show loadZeconnectLibrary;

// Test- and regtest-network addresses from `cargo run --example fixture_addresses` in ffi/.
// Regenerate rather than edit.
const orchardUa2 =
    'utest1dgxp9ecyjckf62qra442g6dhhsgn6eer85eje7d279zjnyawqmh8dp70lrx82advlw5es3d5c3meyh39rc50c55xyeh6clmugg5hgwga';
const orchardUa3 =
    'utest1hyrg6enrj07vzm93hj8r469gfgp29rvkwqpsk3q5x6e4s60ur266sdwtaweyqqzs8dt79lsewekfecgzpe59zr2p97e3nqllkq9syluc';
/// Transparent: P2PKH and P2SH (ua-revisions.json).
const p2pkhPayee = 'tmBGbGFCAGzzZKynp1TD1xVFnmLthXdapG6';
const p2shPayee = 't2873udJLJhQopbsYPZZv558cRNKmTQoqTa';
const sapling4 =
    'ztestsapling1qszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqg5u7gee';
const orchardSaplingUa4 =
    'utest1ynl5yltk5cqjkpvxly9539zpe9ljv96zy8d9ghz7hyh6tjsqplrzssp8e0np9fpwfjkkfrz762rh3ym3plk54qw8nadt7axhq3ydqzkpepys6sfx4zhlacjay0aheg8y509ms9qfgukm53chhzely846cas4k2q2u4gguyvuluujr3g7';
const mainSapling4 =
    'zs1qszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgutvt7d';
const mainOrchardSaplingUa4 =
    'u1w72s8f5gec5y2maq7exfmp2kcg8uhyqjwq7nz9kap6sk7l08vd2dv0wvdh7gc2v9q6n3786akr3femwkjdx0lajsrrcyrgyk9daknstu0pyy9q5cctehxurnc9dzqc7knyaf2prjxh5gmrjes3lya22y4da7mgsnsudhtmpnageaxp0z';
const regtestOrchardUa2 =
    'uregtest1mdl5l4xll5vlzna8cy26mg7e63crz5ukjpdzdzxt5lxdd24a56zk5tnllks8wtfe05uj24e6khgglqxla382k9apn947wckd7gt5m8ea';
const regtestSapling4 =
    'zregtestsapling1qszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgtch9g7';
const regtestOrchardSaplingUa4 =
    'uregtest126p4u93k5aaj257x496u3gujg59enusj0wcpjd2rzwdve9az8k7lxtcat0ht5y63hl8gnmnkjqj4zd0r222cactumlcd8jhs5mvkjqur266jh3jswhmqn6uw6e3806e6czny3sqtnpk4xht80286skcmfn6m0eyesdxqcfhmuv97mlxs';

String _repo() => Directory.current.parent.parent.path;

/// Refuses a host library built from other sources than the binding: an
/// enum that gained a variant keeps uniffi's checksums equal, so a stale
/// library would decode the new values as the old ones.
void _requireMatchingStamps() {
  final lib = File('${_repo()}/ffi/target/debug/STAMP');
  final binding = File('${Directory.current.path}/lib/src/ffi/STAMP');
  final l = lib.existsSync() ? lib.readAsStringSync().trim() : '(missing)';
  final b = binding.existsSync() ? binding.readAsStringSync().trim() : '(missing)';
  if (l != b) {
    throw StateError('host library stamp $l != binding stamp $b: '
        'run ffi/tools/build-native.sh package');
  }
}

void loadHostLibrary() {
  const defined = String.fromEnvironment('ZECONNECT_LIBRARY');
  if (defined.isEmpty) _requireMatchingStamps();
  loadZeconnectLibrary(
    hostLibraryPath: defined.isNotEmpty
        ? defined
        : '${_repo()}/ffi/target/debug/libzeconnect_ffi.dylib',
  );
}

/// Starts `zeconnect-mailbox` on [port] and `zeconnect-ohttp-relay` on
/// [port] + 1, and waits until they answer.
Future<TestMailbox> startMailbox(int port) {
  const defined = String.fromEnvironment('ZECONNECT_MAILBOX_BIN');
  final bin = defined.isNotEmpty
      ? defined
      : '${_repo()}/mailbox/target/debug/zeconnect-mailbox';
  return startTestMailbox(bin, port);
}

/// Passes every mailbox operation to the real mailbox (over Oblivious
/// HTTP) unless a switch below says otherwise. Faults are injected per
/// operation: on the wire every operation is the same POST, so the
/// operation is known only here (CONNECT §3.1).
class SwitchableClient {
  bool down = false;

  /// The next GET that finds a frame reaches the server, which answers;
  /// the answer is then lost on the way back.
  bool loseNextFrameAnswer = false;

  /// DELETE fails as a network error, without reaching the server.
  bool deletesFail = false;

  /// The process dies at the next DELETE, before it is sent.
  bool dieAtDelete = false;

  int deletesSent = 0;

  /// Every GET waits this long first.
  Duration getDelay = Duration.zero;

  /// Holds every GET until completed; [getStarted] completes when the
  /// first one starts waiting.
  Completer<void>? getGate;
  Completer<void>? getStarted;

  /// GETs that pass [getGate] before it holds one.
  int gateSkip = 0;

  /// From the GET numbered [getsFailFrom] (counted in [gets]) on, each
  /// fails as a network error without reaching the server.
  int? getsFailFrom;

  /// GETs started, out now, and the most out at once.
  int gets = 0;
  int getsOut = 0;
  int maxGetsOut = 0;

  Mailbox wrap(MailboxRoute route, http.Client client) => _SwitchedMailbox(this, route, client);
}

class _SwitchedMailbox extends Mailbox {
  _SwitchedMailbox(this.s, super.route, http.Client client) : super(client: client);
  final SwitchableClient s;

  void _gate(String what) {
    if (s.down) throw MailboxException(0, what);
  }

  @override
  Future<void> put(Uint8List id, Uint8List frame) {
    _gate('PUT');
    return super.put(id, frame);
  }

  @override
  Future<Uint8List?> get(Uint8List id) async {
    _gate('GET');
    final n = s.gets++;
    s.getsOut++;
    if (s.getsOut > s.maxGetsOut) s.maxGetsOut = s.getsOut;
    try {
      return await _get(id, n);
    } finally {
      s.getsOut--;
    }
  }

  Future<Uint8List?> _get(Uint8List id, int n) async {
    if (s.getDelay > Duration.zero) await Future<void>.delayed(s.getDelay);
    final gate = s.getGate;
    if (gate != null && s.gateSkip > 0) {
      s.gateSkip--;
    } else if (gate != null) {
      s.getStarted?.complete();
      s.getStarted = null;
      await gate.future;
    }
    final from = s.getsFailFrom;
    if (from != null && n >= from) throw MailboxException(0, 'GET');
    final f = await super.get(id);
    if (f != null && s.loseNextFrameAnswer) {
      s.loseNextFrameAnswer = false;
      throw MailboxException(0, 'GET');
    }
    return f;
  }

  @override
  Future<void> delete(Uint8List id) {
    _gate('DELETE');
    if (s.dieAtDelete) {
      s.dieAtDelete = false;
      throw StateError('process died before DELETE');
    }
    if (s.deletesFail) throw MailboxException(0, 'DELETE');
    s.deletesSent++;
    return super.delete(id);
  }
}

/// A loopback server in front of [upstream]: every request reaches the real
/// server there and is listed in [seen] as `METHOD path`. With [redirect],
/// the real answer comes back under that status and `Location`.
class Front {
  Front._(this._server, this.upstream);
  final HttpServer _server;
  final Uri upstream;
  final seen = <String>[];
  (int, String) Function(HttpRequest request)? redirect;

  String get origin => 'http://127.0.0.1:${_server.port}';

  static Future<Front> start(String upstream) async {
    final f = Front._(await HttpServer.bind('127.0.0.1', 0), Uri.parse(upstream));
    f._server.listen(f._answer);
    return f;
  }

  Future<void> _answer(HttpRequest q) async {
    seen.add('${q.method} ${q.uri}');
    final body = await q.fold(BytesBuilder(), (b, c) => b..add(c));
    final client = http.Client();
    final r = await http.Response.fromStream(await client.send(http.Request(q.method, upstream)
      ..headers['content-type'] = q.headers.value('content-type') ?? 'text/plain'
      ..bodyBytes = body.takeBytes()));
    client.close();
    if (redirect?.call(q) case (final status, final location)?) {
      q.response
        ..statusCode = status
        ..headers.set('location', location);
    } else {
      q.response.statusCode = r.statusCode;
    }
    q.response
      ..headers.set('content-type', r.headers['content-type']!)
      ..add(r.bodyBytes);
    await q.response.close();
  }

  Future<void> close() => _server.close(force: true);
}

/// The real network, except that the POST numbered [throwAt] (from 1) throws
/// [error] in place of being sent.
class ThrowingClient extends http.BaseClient {
  final _inner = http.Client();
  int posts = 0;
  int? throwAt;
  Object error = http.ClientException('reset');

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (request.method == 'POST' && ++posts == throwAt) throw error;
    return _inner.send(request);
  }

  @override
  void close() => _inner.close();
}

const testApp = AppHello(appName: 'Test App', maxZat: 2100000000000000, returnLink: null);

/// The app side, from the package's [TestApp], with the rewrites only
/// these tests need.
class AppDriver extends TestApp {
  AppDriver(super.route, super.now) : super(hello: testApp);

  /// Seals a request whose frame never reaches the mailbox: sent in this
  /// session, never received by the wallet.
  Uint8List requestLost(List<PaymentSpec> payments) => session!.requestPayment(payments, expiresIn(3600)).requestId;

  /// Rewrites the wallet hello this side holds, so a request the wallet
  /// must refuse can be sent. Session layout: core/src/session.rs,
  /// persistence section; hello layout: docs/CONNECT.md §6.1.
  void _rewriteWalletHello(Uint8List Function(Uint8List hello) edit) {
    final b = Uint8List.fromList(session!.toBytes().bytes);
    int epochLen(int o) => 182 + ((b[o + 180] << 8) | b[o + 181]) * 48;
    var o = 3;
    o += epochLen(o);
    final hasPrev = b[o] == 1;
    o += 1;
    if (hasPrev) o += epochLen(o);
    final len = (b[o] << 8) | b[o + 1];
    final hello = edit(Uint8List.sublistView(b, o + 2, o + 2 + len));
    final out = BytesBuilder()
      ..add(b.sublist(0, o))
      ..add([hello.length >> 8, hello.length & 0xff])
      ..add(hello)
      ..add(b.sublist(o + 2 + len));
    session = Session.fromBytes(SessionBytes(bytes: out.toBytes()));
  }

  /// Makes this side believe the wallet declared no payment limit.
  void forgetWalletMaxPayments() {
    _rewriteWalletHello((h) {
      final nameLen = (h[0] << 8) | h[1];
      final capsAt = 2 + nameLen + 1;
      final out = Uint8List.fromList(h.sublist(0, capsAt + 4));
      out[capsAt + 3] &= ~8;
      return out;
    });
    if (session!.info().wallet.maxPayments != 0) throw StateError('max_payments not cleared');
  }

  /// Rewrites the network this side believes the wallet declared, so a
  /// request the wallet must refuse can be sent. Session layout:
  /// core/src/session.rs, persistence section.
  void believeWalletNetwork(Network n) {
    final b = Uint8List.fromList(session!.toBytes().bytes);
    int epochLen(int o) => 182 + ((b[o + 180] << 8) | b[o + 181]) * 48;
    var o = 3;
    o += epochLen(o);
    final hasPrev = b[o] == 1;
    o += 1;
    if (hasPrev) o += epochLen(o);
    o += 2; // wallet hello length
    final nameLen = (b[o] << 8) | b[o + 1];
    o += 2 + nameLen;
    b[o] = switch (n) {
      Network.main => 0,
      Network.test => 1,
      Network.regtest => 2,
    };
    session = Session.fromBytes(SessionBytes(bytes: b));
    if (session!.info().wallet.network != n) {
      throw StateError('network byte not found');
    }
  }
}
