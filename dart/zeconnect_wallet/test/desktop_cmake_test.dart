// native/desktop.cmake, run by CMake itself in script mode: the library a
// Linux or Windows app bundles is the pinned archive's, or the one of
// ZECONNECT_NATIVE_DIR, and anything else stops the build.
//
// CMake is the one on PATH, else the Android SDK's.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

String cmake() {
  final home = Platform.environment['HOME'] ?? '';
  final sdk = Platform.environment['ANDROID_HOME'] ?? '$home/Library/Android/sdk';
  final dir = Directory('$sdk/cmake');
  final candidates = [
    for (final d in (Platform.environment['PATH'] ?? '').split(':')) '$d/cmake',
    if (dir.existsSync()) for (final v in dir.listSync()) '${v.path}/bin/cmake',
  ];
  return candidates.firstWhere((c) => File(c).existsSync(),
      orElse: () => fail('no cmake on PATH or in $sdk/cmake'));
}

void main() {
  late Directory tmp;
  late String served;
  const name = 'zeconnect-native-linux-9.8.7.tar.gz';

  String sha(String path) =>
      (Process.runSync('shasum', ['-a', '256', path]).stdout as String).substring(0, 64);
  void put(String path, String text) => File('${tmp.path}/$path')
    ..createSync(recursive: true)
    ..writeAsStringSync(text);
  void pin(String line) => put('pkg/native/SHA256SUMS', '$line\n');

  setUp(() {
    tmp = Directory.systemTemp.createTempSync('zeconnect-cmake');
    served = '${tmp.path}/served';
    put('pkg/pubspec.yaml', 'name: x\nversion: 9.8.7\n');
    File('native/desktop.cmake').copySync('${(Directory('${tmp.path}/pkg/native')..createSync()).path}/desktop.cmake');
    put('files/linux/x86_64/libzeconnect_ffi.so', 'intel');
    put('files/linux/aarch64/libzeconnect_ffi.so', 'arm');
    Directory(served).createSync();
    Process.runSync('tar', ['-C', '${tmp.path}/files', '-czf', '$served/$name', 'linux']);
    pin('${sha('$served/$name')}  $name');
  });
  tearDown(() => tmp.deleteSync(recursive: true));

  /// The text of the library an app for [platform] would bundle, or CMake's
  /// error.
  (String? library, String error) configure(String platform, {Map<String, String>? env}) {
    put('run.cmake', '''
set(FLUTTER_TARGET_PLATFORM "$platform")
include("${tmp.path}/pkg/native/desktop.cmake")
zeconnect_native(linux libzeconnect_ffi.so library)
file(WRITE "${tmp.path}/build/chosen" "\${library}")
''');
    final build = Directory('${tmp.path}/build')..createSync();
    final chosen = File('${build.path}/chosen');
    if (chosen.existsSync()) chosen.deleteSync();
    final r = Process.runSync(cmake(), ['-P', '${tmp.path}/run.cmake'],
        workingDirectory: build.path,
        environment: env ?? {'ZECONNECT_NATIVE_BASE_URL': 'file://$served'});
    return (
      r.exitCode == 0 ? File(chosen.readAsStringSync()).readAsStringSync() : null,
      (r.stderr as String).replaceAll(RegExp(r'\s+'), ' '),
    );
  }

  test('each architecture gets its own library of the pinned archive', () {
    expect(configure('linux-x64'), ('intel', ''));
    expect(configure('linux-arm64'), ('arm', ''));
  });

  test('a verified archive is kept, and a kept one that changed is fetched again', () {
    expect(configure('linux-x64').$1, 'intel');
    File('$served/$name').renameSync('$served/away');
    expect(configure('linux-x64').$1, 'intel', reason: 'no second download');
    final kept = Directory('${tmp.path}/build/zeconnect-native')
        .listSync(recursive: true)
        .whereType<File>()
        .singleWhere((f) => f.path.endsWith(name));
    kept.writeAsStringSync('changed');
    expect(configure('linux-x64').$2, contains('cannot download'));
    File('$served/away').renameSync('$served/$name');
    expect(configure('linux-x64').$1, 'intel');
  });

  test('another archive under the pinned name is refused, on every try', () {
    put('files/linux/x86_64/libzeconnect_ffi.so', 'other');
    Process.runSync('tar', ['-C', '${tmp.path}/files', '-czf', '$served/$name', 'linux']);
    for (var i = 0; i < 2; i++) {
      final (library, error) = configure('linux-x64');
      expect(library, isNull);
      expect(error, contains('SHA-256 mismatch'));
    }
  });

  test('a version with no pin, a pin of another version or a short one is refused', () {
    final good = sha('$served/$name');
    for (final line in [
      '$good  zeconnect-native-linux-9.8.6.tar.gz',
      '$good  zeconnect-native-windows-9.8.7.zip',
      '${good.substring(1)}  $name',
      '',
    ]) {
      pin(line);
      final (library, error) = configure('linux-x64');
      expect(library, isNull, reason: line);
      expect(error, contains('has no linux library to download'), reason: line);
    }
  });

  test('another architecture is refused', () {
    for (final p in ['linux-riscv64', 'linux-x86', '']) {
      final (library, error) = configure(p);
      expect(library, isNull, reason: p);
      expect(error, contains('no library for'), reason: p);
    }
  });

  test('ZECONNECT_NATIVE_DIR is used without a pin, and refused without the library', () {
    pin('');
    expect(configure('linux-x64', env: {'ZECONNECT_NATIVE_DIR': '${tmp.path}/files'}), ('intel', ''));
    final (library, error) = configure('linux-x64', env: {'ZECONNECT_NATIVE_DIR': served});
    expect(library, isNull);
    expect(error, contains('holds no linux/x86_64/libzeconnect_ffi.so'));
  });
}
