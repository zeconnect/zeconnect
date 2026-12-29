/// A desktop build's own check, run by `tool/desktop_check.sh`: this app opens
/// the library it was built with, pairs a wallet with an app over the mailbox
/// it is given, and pays one request with a send that builds nothing real.
/// It prints one line and exits 0, or 1 when any step fails.
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/widgets.dart';
import 'package:zeconnect_wallet/testing.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'main.dart' show DemoWallet;

const _relay = String.fromEnvironment('CHECK_RELAY');
const _ohttpRelay = String.fromEnvironment('CHECK_OHTTP_RELAY');
const _keysHash = String.fromEnvironment('CHECK_KEYS_HASH');

/// A test-network address with an Orchard receiver (test/support.dart).
const _payee =
    'utest1dgxp9ecyjckf62qra442g6dhhsgn6eer85eje7d279zjnyawqmh8dp70lrx82advlw5es3d5c3meyh39rc50c55xyeh6clmugg5hgwga';
const _txid = '64f0bd7fe30ce23753358fe3a2dc835b8fba9c0274c4e2c54a6f73114cb55639';

void _need(bool ok, String what) {
  if (!ok) throw StateError(what);
}

Future<void> _until(String what, FutureOr<bool> Function() done) async {
  for (var i = 0; i < 120; i++) {
    if (await done()) return;
    await Future<void>.delayed(const Duration(milliseconds: 250));
  }
  throw StateError('no $what');
}

Future<String> _check() async {
  loadZeconnectLibrary();
  final info = buildInfo();
  final route = MailboxRoute(
    relay: _relay,
    ohttpRelay: _ohttpRelay,
    keysHash: Uint8List.fromList(
        [for (var i = 0; i < _keysHash.length; i += 2) int.parse(_keysHash.substring(i, i + 2), radix: 16)]),
  );
  final app = TestApp(route, () => DateTime.now().millisecondsSinceEpoch ~/ 1000);
  final wallet = ZeconnectSession(
    hello: () => const WalletHello(
      walletName: 'Desktop check',
      network: Network.test,
      multiRecipient: true,
      nu63: true,
      queries: true,
      maxPayments: 0,
      swaps: false,
      handoffReturn: false,
      lifecycle: true,
    ),
    secrets: DemoWallet(),
    ledger: DemoWallet(),
  );
  final paired = await wallet.pair(await app.offer());
  _need(paired is Done<String>, 'pairing: $paired');
  await _until('answer from the wallet', app.acceptMsg1);
  final c = wallet.connector!;
  await _until('answer from the app', () async {
    await c.poll();
    return c.phase == WalletPhase.confirming;
  });
  _need(app.code != null && c.confirmationCode == app.code, 'the two codes differ');
  _need(await wallet.confirm('demo') is Done<HandoffReturn?>, 'confirm was refused');
  final id = await app.request([const PaymentSpec(address: _payee, amountZat: 1000, label: 'Ana')]);
  await _until('request at the wallet', () async {
    await c.poll();
    return c.requests.isNotEmpty;
  });
  _need(c.requests.single.payments.single.amountZat == 1000, 'the wallet read another amount');
  await wallet.payAndAnswer(id, () async => (end: SendEnd.broadcast, txid: _txid, reason: ''),
      release: () async {});
  EventPaymentResult? answer;
  await _until('result at the app', () async {
    final e = await app.nextEvent(tries: 1);
    if (e is EventPaymentResult) answer = e;
    return answer != null;
  });
  _need(answer!.result.status == ResultStatus.broadcast, 'result ${answer!.result.status}');
  await wallet.disconnect();
  app.close();
  return '${Platform.operatingSystem} ${Platform.version.split('"')[1]}, '
      'dev relay ${info.devRelay}, debug assertions ${info.debugAssertions}';
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const SizedBox());
  String line;
  var failed = false;
  try {
    line = 'desktop check: ok (${await _check().timeout(const Duration(minutes: 2))})';
  } catch (e) {
    failed = true;
    line = 'desktop check: FAILED: $e';
  }
  stdout.writeln(line);
  // A Windows app has no console: the same line goes to a file when asked.
  final file = Platform.environment['CHECK_RESULT_FILE'];
  if (file != null) File(file).writeAsStringSync('$line\n', flush: true);
  await stdout.flush();
  exit(failed ? 1 : 0);
}
