/// Opens the zeconnect_ffi native library for this platform.
library;

import 'dart:ffi';
import 'dart:io';

import 'package:flutter/foundation.dart' show kDebugMode;

import 'ffi/zeconnect_ffi.dart';

/// iOS: the app links `libzeconnect_ffi.a` into the Runner executable.
/// Android: the app ships `libzeconnect_ffi.so` in its jniLibs.
/// Desktop host (`flutter test`): [hostLibraryPath], else the path passed as
/// `--dart-define=ZECONNECT_LIBRARY=…`.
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
    const defined = String.fromEnvironment('ZECONNECT_LIBRARY');
    final path = hostLibraryPath ?? defined;
    if (path.isEmpty) {
      throw StateError(
          'no zeconnect_ffi library path: pass hostLibraryPath or ZECONNECT_LIBRARY');
    }
    configureDefaultBindings(libraryPath: path);
  }
  requireReleaseLibrary(debug: kDebugMode, info: buildInfo());
  _loaded = true;
}

bool _loaded = false;

/// Whether [tryLoadZeconnectLibrary] or [loadZeconnectLibrary] opened the
/// library in this process.
bool get zeconnectLoaded => _loaded;

/// Opens the library once and never throws: false, with [log] told why,
/// when this platform has no library or opening it failed. A desktop host
/// needs `--dart-define=ZECONNECT_LIBRARY=<path>` or [hostLibraryPath].
bool tryLoadZeconnectLibrary({String? hostLibraryPath, void Function(String)? log}) {
  if (_loaded) return true;
  const defined = String.fromEnvironment('ZECONNECT_LIBRARY');
  if (!Platform.isIOS && !Platform.isAndroid && (hostLibraryPath ?? defined).isEmpty) {
    log?.call('zeconnect: no native library for this platform');
    return false;
  }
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
