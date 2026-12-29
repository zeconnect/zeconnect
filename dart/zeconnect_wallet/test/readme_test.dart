// REFERENCE.md's code blocks under "Quick start", "Answer status questions" and
// "Access modules" are example/lib/wallet_session.dart, status.dart and
// access.dart, which the analyzer and the tests compile: they must not drift
// apart.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

/// The first dart code block after the heading [heading].
String block(String reference, String heading) {
  final start = reference.indexOf('\n$heading\n');
  expect(start, isNot(-1), reason: heading);
  final open = reference.indexOf('```dart\n', start) + '```dart\n'.length;
  return reference.substring(open, reference.indexOf('```', open));
}

void main() {
  final reference = File('REFERENCE.md').readAsStringSync();

  test('the quick start is example/lib/wallet_session.dart verbatim', () {
    expect(block(reference, '## Quick start'), File('example/lib/wallet_session.dart').readAsStringSync());
  });

  test('the status queries are example/lib/status.dart verbatim', () {
    expect(block(reference, '### Answer status questions'), File('example/lib/status.dart').readAsStringSync());
  });

  test('the access block is example/lib/access.dart verbatim', () {
    expect(block(reference, '## Access modules (optional)'), File('example/lib/access.dart').readAsStringSync());
  });
}
