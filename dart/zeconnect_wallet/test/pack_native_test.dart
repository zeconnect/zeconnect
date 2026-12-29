// ffi/tools/pack-native.py on a macOS framework, whose layout is made of
// links: they survive packing, and a link that leaves the archive is refused.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory tmp;
  final script = '${Directory.current.parent.parent.path}/ffi/tools/pack-native.py';

  ProcessResult run(String cmd, List<String> args) => Process.runSync(cmd, args, workingDirectory: tmp.path);
  ProcessResult pack(String out, List<String> files) => run('python3', ['-I', script, out, ...files]);
  void link(String path, String target) => Link('${tmp.path}/$path').createSync(target);

  const files = ['F/Versions/A/F', 'F/Versions/A/Resources/Info.plist'];
  const links = {'F/Versions/Current': 'A', 'F/F': 'Versions/Current/F', 'F/Resources': 'Versions/Current/Resources'};

  setUp(() {
    tmp = Directory.systemTemp.createTempSync('zeconnect-pack');
    for (final f in files) {
      File('${tmp.path}/$f')
        ..createSync(recursive: true)
        ..writeAsStringSync(f);
    }
    links.forEach(link);
  });
  tearDown(() => tmp.deleteSync(recursive: true));

  test('a framework is unpacked with its links, and packs to the same bytes in any order', () {
    final all = [...files, ...links.keys];
    for (final (out, unpack) in [
      ('a.zip', ['unzip', '-q', '../a.zip']),
      ('a.tar.gz', ['tar', '-xzf', '../a.tar.gz']),
    ]) {
      expect(pack(out, all).exitCode, 0);
      expect(pack('again-$out', all.reversed.toList()).exitCode, 0);
      expect(File('${tmp.path}/again-$out').readAsBytesSync(), File('${tmp.path}/$out').readAsBytesSync());
      final dir = Directory('${tmp.path}/out-$out')..createSync();
      expect(Process.runSync(unpack.first, unpack.sublist(1), workingDirectory: dir.path).exitCode, 0);
      links.forEach((path, target) => expect(Link('${dir.path}/$path').targetSync(), target));
      expect(File('${dir.path}/F/F').readAsStringSync(), files.first);
    }
  });

  test('a link that is absolute, climbs, dangles, loops or names an unpacked file is refused', () {
    File('${tmp.path}/F/unpacked').writeAsStringSync('');
    for (final target in ['/etc/hosts', '../outside', 'missing', 'Versions/Current/missing', 'bad', 'unpacked']) {
      link('F/bad', target);
      final r = pack('bad.zip', [...files, ...links.keys, 'F/bad']);
      expect(r.exitCode, isNot(0), reason: target);
      expect(r.stderr, contains('which is not packed'), reason: target);
      expect(File('${tmp.path}/bad.zip').existsSync(), isFalse, reason: target);
      Link('${tmp.path}/F/bad').deleteSync();
    }
  });
}
