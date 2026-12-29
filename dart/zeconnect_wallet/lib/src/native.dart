/// Opens the zeconnect_ffi native library for this platform.
library;

import 'dart:ffi';
import 'dart:io';

import 'package:flutter/foundation.dart' show kDebugMode, visibleForTesting;

import 'ffi/zeconnect_ffi.dart';

/// iOS: a framework the app loads at launch, or `libzeconnect_ffi.a` linked
/// into its executable. Android: `libzeconnect_ffi.so` in its jniLibs.
/// macOS, Linux and Windows: [hostLibraryPath], else the path passed as
/// `--dart-define=ZECONNECT_LIBRARY=…`, else [bundledLibraryPath], where the
/// plugin puts it. `flutter test` runs in no app and needs one of the first
/// two.
///
/// Call once, before any other API of this package.
void loadZeconnectLibrary({String? hostLibraryPath}) {
  if (Platform.isIOS) {
    configureDefaultBindings(dynamicLibrary: DynamicLibrary.process());
  } else if (Platform.isAndroid) {
    configureDefaultBindings(
      dynamicLibrary: DynamicLibrary.open('libzeconnect_ffi.so'),
    );
  } else {
    final path = _desktopLibrary(hostLibraryPath);
    if (path == null) {
      throw StateError('no zeconnect_ffi library in this app: '
          'pass hostLibraryPath or ZECONNECT_LIBRARY');
    }
    configureDefaultBindings(dynamicLibrary: DynamicLibrary.open(path));
  }
  requireReleaseLibrary(debug: kDebugMode, info: buildInfo());
  _loaded = true;
}

/// The library to open on a desktop, or null when there is none.
String? _desktopLibrary(String? hostLibraryPath) {
  const defined = String.fromEnvironment('ZECONNECT_LIBRARY');
  final given = hostLibraryPath ?? defined;
  if (given.isNotEmpty) return given;
  final bundled = bundledLibraryPath(Platform.operatingSystem, Platform.resolvedExecutable);
  return bundled != null && File(bundled).existsSync() ? bundled : null;
}

/// Where a desktop app built with this plugin holds the library, given
/// `Platform.operatingSystem` and the absolute path of the app's
/// [executable]; null on another system. The full path is opened, so that no
/// library of the same name elsewhere on the machine is loaded instead.
@visibleForTesting
String? bundledLibraryPath(String os, String executable) {
  final dir = executable.substring(0, executable.lastIndexOf(os == 'windows' ? r'\' : '/') + 1);
  return switch (os) {
    'macos' => '$dir../Frameworks/ZeconnectFfi.framework/ZeconnectFfi',
    'linux' => '${dir}lib/libzeconnect_ffi.so',
    'windows' => '${dir}zeconnect_ffi.dll',
    _ => null,
  };
}

bool _loaded = false;

/// Whether [tryLoadZeconnectLibrary] or [loadZeconnectLibrary] opened the
/// library in this process.
bool get zeconnectLoaded => _loaded;

/// Opens the library once and never throws: false, with [log] told why,
/// when this app has no library or opening it failed.
bool tryLoadZeconnectLibrary({String? hostLibraryPath, void Function(String)? log}) {
  if (_loaded) return true;
  try {
    loadZeconnectLibrary(hostLibraryPath: hostLibraryPath);
  } on Object catch (e) {
    log?.call('zeconnect: native library not loaded: $e');
    return false;
  }
  return true;
}

/// A build that is not a debug build refuses a native library compiled for
/// development: one that accepts an http relay named in an offer, or an
/// unoptimised one. Build release libraries with `PROFILE=release`.
void requireReleaseLibrary({required bool debug, required BuildInfo info}) {
  if (debug) return;
  if (info.devRelay) {
    throw StateError('the zeconnect_ffi library was built with dev-relay');
  }
  if (info.debugAssertions) {
    throw StateError('the zeconnect_ffi library is a debug build');
  }
}
