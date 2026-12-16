// The README's quick start is example/wallet_session.dart, which the
// analyzer compiles: the two must not drift apart.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('the README quick start is example/wallet_session.dart verbatim', () {
    final readme = File('README.md').readAsStringSync();
    final example = File('example/wallet_session.dart').readAsStringSync();
    final start = readme.indexOf('## Quick start');
    expect(start, isNot(-1));
    final open = readme.indexOf('```dart\n', start) + '```dart\n'.length;
    final close = readme.indexOf('```', open);
    expect(readme.substring(open, close), example);
  });
}
