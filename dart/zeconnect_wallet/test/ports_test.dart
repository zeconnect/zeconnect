// Test files run in parallel, each with a mailbox on its default port and
// its relay on port + 1: no two files may share either.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('every test file has its own mailbox and relay ports', () {
    final re = RegExp(r"int\.fromEnvironment\('ZECONNECT_\w+PORT', defaultValue: (\d+)\)");
    final owner = <int, String>{};
    final clashes = <String>[];
    for (final f in Directory('test').listSync().whereType<File>().where((f) => f.path.endsWith('.dart'))) {
      for (final m in re.allMatches(f.readAsStringSync())) {
        final p = int.parse(m.group(1)!);
        for (final q in [p, p + 1]) {
          final prev = owner[q];
          if (prev != null) clashes.add('$q: $prev and ${f.path}');
          owner[q] = f.path;
        }
      }
    }
    expect(owner, isNotEmpty);
    expect(clashes, isEmpty);
  });
}
