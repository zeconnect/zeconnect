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
