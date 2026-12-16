import 'package:flutter/material.dart';
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'handoff.dart';

/// Secrets in memory, so the example builds without a secure-storage
/// package. A wallet passes its Keychain / Keystore-backed storage.
class _MemorySecrets implements SecretStrings {
  final _m = <String, String>{};
  @override
  Future<String?> read(String key) async => _m[key];
  @override
  Future<void> write(String key, String value) async => _m[key] = value;
  @override
  Future<void> delete(String key) async => _m.remove(key);
}

void main() {
  tryLoadZeconnectLibrary(log: debugPrint);
  final session = ZeconnectSession(hello: () => null, secrets: _MemorySecrets());
  runApp(ExampleWallet(session: session));
}

class ExampleWallet extends StatefulWidget {
  const ExampleWallet({super.key, required this.session});
  final ZeconnectSession session;

  @override
  State<ExampleWallet> createState() => _ExampleWalletState();
}

class _ExampleWalletState extends State<ExampleWallet> {
  late final SessionHandoff _handoff;
  HandoffEvent? _last;

  @override
  void initState() {
    super.initState();
    _handoff = startHandoff(widget.session, (e) => setState(() => _last = e));
  }

  @override
  void dispose() {
    _handoff.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
        home: Scaffold(
          body: Center(
            child: Text(switch (_last) {
              null => 'No app has handed over an offer.',
              HandoffOffer() => 'An app handed over an offer.',
              WakeReceived() => 'The app handed back the turn.',
              HandoffRefusal(:final reason) => reason,
            }),
          ),
        ),
      );
}
