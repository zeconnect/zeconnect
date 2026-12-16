// The README's code blocks under "Quick start" and "Same-device handoff"
// are example/lib/wallet_session.dart and example/lib/handoff.dart, which
// the analyzer and the example's builds compile: they must not drift apart.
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

  test('the README same-device handoff is example/lib/handoff.dart verbatim', () {
    expect(block(readme, '## Same-device handoff'), File('example/lib/handoff.dart').readAsStringSync());
  });
}
