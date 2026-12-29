// The pins of the native libraries a wallet downloads: native/SHA256SUMS
// (read by the Gradle task, the podspecs and native/desktop.cmake),
// native/BUILD, and the literals of the SwiftPM manifests, all for
// pubspec.yaml's version.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

String version() =>
    RegExp(r'^version:\s*(\S+)', multiLine: true).firstMatch(File('pubspec.yaml').readAsStringSync())!.group(1)!;

/// File name to SHA-256, from a `shasum -a 256` listing.
Map<String, String> sums(String text) => {
      for (final line in text.split('\n').where((l) => l.trim().isNotEmpty))
        RegExp(r'^([0-9a-f]{64}) [ *](\S+)$').firstMatch(line.trim())!.group(2)!:
            RegExp(r'^([0-9a-f]{64}) ').firstMatch(line.trim())!.group(1)!,
    };

String? literal(String swift, String name) =>
    RegExp('^let $name = "([^"]*)"\$', multiLine: true).firstMatch(swift)?.group(1);

void main() {
  final v = version();
  final pinned = sums(File('native/SHA256SUMS').readAsStringSync());
  final phones = {'zeconnect-native-android-$v.tar.gz', 'zeconnect-native-ios-$v.zip'};
  final desktops = {
    'zeconnect-native-linux-$v.tar.gz',
    'zeconnect-native-macos-$v.zip',
    'zeconnect-native-windows-$v.zip',
  };

  test('native/SHA256SUMS pins the phone archives of this version, and all the desktop ones or none', () {
    expect(pinned.keys.toSet(), anyOf(phones, phones.union(desktops)));
  });

  test('native/BUILD is the release of this version', () {
    final build = File('native/BUILD').readAsLinesSync();
    expect(build, contains('version=$v'));
    expect(build.where((l) => l.startsWith('stamp=')), hasLength(1));
  });

  test("each Package.swift's literals are this version and its archive's pin, or empty without one", () {
    for (final system in ['ios', 'macos']) {
      final swift = File('$system/zeconnect_wallet/Package.swift').readAsStringSync();
      final pin = pinned['zeconnect-native-$system-$v.zip'];
      expect(literal(swift, 'nativeVersion'), pin == null ? '' : v, reason: system);
      expect(literal(swift, 'nativeChecksum'), pin ?? '', reason: system);
    }
  });

  test('sums reads shasum lines and refuses others', () {
    expect(sums('${'a' * 64}  x.zip\n${'b' * 64} *y.tar.gz\n'), {'x.zip': 'a' * 64, 'y.tar.gz': 'b' * 64});
    expect(() => sums('${'A' * 64}  x.zip'), throwsA(anything));
    expect(() => sums('${'a' * 63}  x.zip'), throwsA(anything));
  });
}
