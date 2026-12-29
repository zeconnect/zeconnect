// A build that is not a debug build refuses a native library compiled for
// development.
import 'package:flutter_test/flutter_test.dart';
import 'package:zeconnect_wallet/src/native.dart' show bundledLibraryPath;
import 'package:zeconnect_wallet/zeconnect_wallet.dart';

import 'support.dart';

void main() {
  const dev = BuildInfo(devRelay: true, debugAssertions: true);
  const devRelayOnly = BuildInfo(devRelay: true, debugAssertions: false);
  const unoptimised = BuildInfo(devRelay: false, debugAssertions: true);
  const clean = BuildInfo(devRelay: false, debugAssertions: false);

  test('a release build refuses a dev-relay or unoptimised library', () {
    for (final i in [dev, devRelayOnly, unoptimised]) {
      expect(() => requireReleaseLibrary(debug: false, info: i), throwsStateError);
    }
  });

  test('a release build runs on a release library; a debug build on any', () {
    requireReleaseLibrary(debug: false, info: clean);
    for (final i in [dev, devRelayOnly, unoptimised, clean]) {
      requireReleaseLibrary(debug: true, info: i);
    }
  });

  test('the host test library reports the dev build it is', () {
    loadHostLibrary();
    final info = buildInfo();
    expect((info.devRelay, info.debugAssertions), (true, true));
  });

  test('a desktop app opens the library inside its own bundle', () {
    expect(bundledLibraryPath('macos', '/Applications/W.app/Contents/MacOS/W'),
        '/Applications/W.app/Contents/MacOS/../Frameworks/ZeconnectFfi.framework/ZeconnectFfi');
    expect(bundledLibraryPath('linux', '/opt/w/w'), '/opt/w/lib/libzeconnect_ffi.so');
    expect(bundledLibraryPath('windows', r'C:\Program Files\W\w.exe'), r'C:\Program Files\W\zeconnect_ffi.dll');
    expect(bundledLibraryPath('fuchsia', '/w'), isNull);
  });
}
