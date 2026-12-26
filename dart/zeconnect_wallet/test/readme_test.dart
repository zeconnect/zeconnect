// The README's code blocks under "Quick start", "Answer status queries" and
// "Access modules" are example/lib/wallet_session.dart, status.dart and
// access.dart, which the analyzer and the tests compile: they must not drift
// apart.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// The first dart code block after the heading [heading].
String block(String readme, String heading) {
  final start = readme.indexOf('\n$heading\n');
  expect(start, isNot(-1), reason: heading);
  final open = readme.indexOf('```dart\n', start) + '```dart\n'.length;
  return readme.substring(open, readme.indexOf('```', open));
}

void main() {
  final readme = File('README.md').readAsStringSync();

  test('the README quick start is example/lib/wallet_session.dart verbatim', () {
    expect(block(readme, '## Quick start'), File('example/lib/wallet_session.dart').readAsStringSync());
  });

  test('the README status queries are example/lib/status.dart verbatim', () {
    expect(block(readme, '## 8. Answer status queries'), File('example/lib/status.dart').readAsStringSync());
  });

  test('the README access block is example/lib/access.dart verbatim', () {
    expect(block(readme, '## Access modules (optional)'), File('example/lib/access.dart').readAsStringSync());
  });
}
