// The pins of the native libraries a wallet downloads: native/SHA256SUMS
// (read by the Gradle task and the podspec), native/BUILD, and the literals
// of the SwiftPM manifest, all for pubspec.yaml's version.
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
  final swift = File('ios/zeconnect_wallet/Package.swift').readAsStringSync();

  test('native/SHA256SUMS pins both archives of this version, and only them', () {
    expect(pinned.keys.toSet(), {'zeconnect-native-android-$v.tar.gz', 'zeconnect-native-ios-$v.zip'});
  });

  test('native/BUILD is the release of this version', () {
    final build = File('native/BUILD').readAsLinesSync();
    expect(build, contains('version=$v'));
    expect(build.where((l) => l.startsWith('stamp=')), hasLength(1));
  });

  test("Package.swift's literals are this version and the iOS archive's pin", () {
    expect(literal(swift, 'nativeVersion'), v);
    expect(literal(swift, 'nativeChecksum'), pinned['zeconnect-native-ios-$v.zip']);
  });

  test('sums reads shasum lines and refuses others', () {
    expect(sums('${'a' * 64}  x.zip\n${'b' * 64} *y.tar.gz\n'), {'x.zip': 'a' * 64, 'y.tar.gz': 'b' * 64});
    expect(() => sums('${'A' * 64}  x.zip'), throwsA(anything));
    expect(() => sums('${'a' * 63}  x.zip'), throwsA(anything));
  });
}
