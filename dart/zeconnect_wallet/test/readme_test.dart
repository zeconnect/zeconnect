// The package's pages point to the example's files and to each other's
// headings: every relative link must lead to a file, and every anchor to a
// heading of it.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

final _fence = RegExp(r'^ *```.*?^ *```', multiLine: true, dotAll: true);

/// The anchors GitHub gives the headings of [markdown].
Set<String> anchors(String markdown) => {
      for (final m in RegExp(r'^#+ (.+)$', multiLine: true).allMatches(markdown.replaceAll(_fence, '')))
        m[1]!.toLowerCase().replaceAll(RegExp(r'[^\w\- ]'), '').replaceAll(' ', '-'),
    };

/// The relative links of [page] that lead nowhere.
List<String> deadLinks(File page) {
  final text = page.readAsStringSync();
  final dead = <String>[];
  for (final m in RegExp(r'\]\(([^)\s]+)\)').allMatches(text.replaceAll(_fence, ''))) {
    final link = m[1]!;
    if (link.contains('://')) continue;
    final [path, ...anchor] = link.split('#');
    final target = path.isEmpty ? page.path : '${page.parent.path}/$path';
    final found = FileSystemEntity.typeSync(target) != FileSystemEntityType.notFound;
    if (!found || (anchor.isNotEmpty && !anchors(File(target).readAsStringSync()).contains(anchor.single))) {
      dead.add(link);
    }
  }
  return dead;
}

void main() {
  for (final path in ['README.md', 'REFERENCE.md', 'example/README.md']) {
    test('every relative link of $path leads somewhere', () {
      expect(deadLinks(File(path)), isEmpty);
    });
  }

  test('REFERENCE.md links each of the example\'s samples', () {
    final reference = File('REFERENCE.md').readAsStringSync();
    for (final sample in ['wallet_session', 'status', 'access']) {
      expect(reference, contains('](example/lib/$sample.dart)'));
    }
  });

  test('a missing file and a missing heading are dead, a real one is not', () {
    final dir = Directory.systemTemp.createTempSync('links');
    addTearDown(() => dir.deleteSync(recursive: true));
    final page = File('${dir.path}/page.md')
      ..writeAsStringSync('# On `a` phone (iOS)\n[a](#on-a-phone-ios) [b](page.md) [c](#gone) [d](gone.md)\n'
          '```\n# not a heading\n```\n[e](#not-a-heading) [f](https://example.com/x)\n');
    expect(deadLinks(page), ['#gone', 'gone.md', '#not-a-heading']);
  });
}
