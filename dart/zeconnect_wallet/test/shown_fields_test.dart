// Every field an app can put in a request is on the review, or is named here
// with the reason it is not (CONNECT §6.2 rule 13, SWAP §2 rule 6). The
// fields are read from the generated binding, so one added to the protocol
// fails this test until the review shows it or a reason is given.
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'session_test.dart' show Secrets;

/// The fields of [type] in the generated binding.
Set<String> fieldsOf(String type) {
  final src = File('lib/src/ffi/zeconnect_ffi.dart').readAsStringSync();
  final body = RegExp('^(?:final )?class $type (?:extends Event )?\\{\\n(.*?)^\\}', multiLine: true, dotAll: true)
      .firstMatch(src)![1]!;
  return {for (final m in RegExp(r'^  (?:late )?final [\w<>?, ]+ (\w+)(?: =.*)?;$', multiLine: true).allMatches(body)) m[1]!};
}

/// The binding's types that carry a request, and for each field the text the
/// review shows for it.
const address = 'utest1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const payment = CheckedPayment(
    address: address, amountZat: 123456789, label: 'Ana', memo: 'for dinner\nand the taxi', message: 'pay by Friday',
    transparent: true);
const swap = SwapPaymentSpec(
    zat: 718453,
    asset: 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
    recipient: '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2',
    label: 'Bo',
    expires: 1900000000,
    owed: '7.25');
const shown = <String, Map<String, String>>{
  'CheckedPayment': {
    'address': address,
    'amountZat': '1.23456789 ZEC',
    'label': 'Ana',
    'memo': 'for dinner\nand the taxi',
    'message': 'pay by Friday',
    'transparent': 'Public: anyone can see this address and the amount on the Zcash chain.',
  },
  'EventPaymentRequest': {'requestId': 'K7QM'},
  'SwapPaymentSpec': {
    'zat': '0.00718453 ZEC',
    'asset': 'eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
    'recipient': '0xf842d34A6Ee667a6aDa37791dCc030e6c0eC2Eb2',
    'label': 'Bo',
    'owed': '7.25',
  },
  'EventSwapPaymentRequest': {'requestId': 'K7QM'},
};

/// Fields with no text of their own on the review, and why.
const notShown = <String, Map<String, String>>{
  'CheckedPayment': {},
  'EventPaymentRequest': {
    'uri': 'the core read it into payments, each shown whole; what it says beyond them is not paid (outputsMismatch)',
    'payments': 'each is shown by the fields of CheckedPayment',
    'expires': 'enforced by the signing gate; past it the review closes and says so',
  },
  'SwapPaymentSpec': {'expires': 'as for a payment request'},
  'EventSwapPaymentRequest': {'payment': 'shown by the fields of SwapPaymentSpec'},
};

class _Connector extends WalletConnector {
  _Connector(this._requests, this._swaps)
      : super(
            wallet: const WalletHello(
                walletName: 'W', network: Network.test, multiRecipient: true, nu63: true, queries: false,
                maxPayments: 0, swaps: true, handoffReturn: false),
            store: MemoryWalletStore()) {
    app = const AppHello(appName: 'Shown App', maxZat: 1, returnLink: null);
  }
  final List<IncomingRequest> _requests;
  final List<IncomingSwapRequest> _swaps;
  @override
  List<IncomingRequest> get requests => _requests;
  @override
  List<IncomingSwapRequest> get swapRequests => _swaps;
  @override
  String requestCode(Uint8List requestId) => 'K7QM';
}

class _Session extends ZeconnectSession {
  _Session(this._c) : super(hello: () => null, secrets: Secrets()) {
    account = 'acct';
  }
  final WalletConnector _c;
  @override
  WalletConnector? get connector => _c;
}

class _Ui extends ZeconnectWalletUi {
  Never _unused() => throw StateError('nothing is sent here');
  @override
  String? get accountId => 'acct';
  @override
  Future<PreparedPayment> preparePayment(IncomingRequest request, String account) async =>
      PreparedPayment(feeZat: 10000, totalZat: 123466789, send: () async => _unused());
  @override
  Future<PreparedSwap> prepareSwap(IncomingSwapRequest request, String account) async => PreparedSwap(
      deposit: const SwapDeposit(provider: 'prov', depositAddress: 't1deposit', quoted: '7.18'),
      assetName: 'USDC on Base',
      quotedReceive: '7.18 USDC',
      feeZat: 15000,
      totalZat: 733453,
      send: () async => _unused());
}

void main() {
  test('every field of a request is shown or named with a reason', () {
    for (final type in shown.keys) {
      final (on, off) = (shown[type]!.keys.toSet(), notShown[type]!.keys.toSet());
      expect(on.intersection(off), isEmpty, reason: type);
      expect({...on, ...off}, fieldsOf(type), reason: type);
    }
  });

  Future<Set<String>> texts(WidgetTester t, PendingRequest r, List<Key> open) async {
    t.view.physicalSize = const Size(1000, 4000);
    t.view.devicePixelRatio = 1;
    addTearDown(t.view.reset);
    final c = _Connector([if (r is IncomingRequest) r], [if (r is IncomingSwapRequest) r]);
    final s = _Session(c);
    await t.pumpWidget(MaterialApp(onGenerateRoute: (_) => zeconnectReviewRoute(s, _Ui(), r)));
    await t.pumpAndSettle();
    for (final k in open) {
      await t.tap(find.byKey(k));
      await t.pump();
    }
    return {
      for (final e in find.byWidgetPredicate((w) => w is Text || w is SelectableText).evaluate())
        switch (e.widget) {
          Text(:final data?) => data,
          SelectableText(:final data?) => data,
          _ => '',
        }
    };
  }

  testWidgets('a payment review shows each of them, the total, the fee and whose name the app name is', (t) async {
    final seen = await texts(
        t, IncomingRequest(Uint8List(16), 'zcash:$address', const [payment], expires: 1900000000), [ZeconnectKeys.fullAddress(0)]);
    expect(seen, containsAll([...shown['CheckedPayment']!.values, ...shown['EventPaymentRequest']!.values]));
    expect(seen, containsAll(['0.0001 ZEC', '1.23466789 ZEC', '“Shown App” is the name the app gave itself.']));
  });

  testWidgets('a swap review shows each of them beside the quote', (t) async {
    final seen = await texts(t, IncomingSwapRequest(Uint8List(16), swap), [ZeconnectKeys.swapTokenId]);
    expect(seen, containsAll([...shown['SwapPaymentSpec']!.values, ...shown['EventSwapPaymentRequest']!.values]));
    expect(seen, containsAll(['7.18 USDC', 'Owed, according to Shown App', 'USDC on Base', 't1deposit', 'prov',
        '0.00015 ZEC', '0.00733453 ZEC', '“Shown App” is the name the app gave itself.']));
  });

  testWidgets('what a request leaves out has no row', (t) async {
    final plain = await texts(
        t,
        IncomingRequest(Uint8List(16), 'zcash:$address',
            const [CheckedPayment(address: address, amountZat: 1, label: null, memo: null, message: null)]),
        []);
    expect(plain.where((s) => s.startsWith('Memo') || s.startsWith('Message') || s.startsWith('Named by') || s.startsWith('Public')), isEmpty);
    await t.pumpWidget(const SizedBox());
    final swapPlain = await texts(t, IncomingSwapRequest(Uint8List(16), swap.copyWith(owed: '', label: '')), []);
    expect(swapPlain.where((s) => s.startsWith('Owed') || s.startsWith('Named by')), isEmpty);
  });
}
