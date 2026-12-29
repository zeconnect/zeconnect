# Bundles zeconnect_ffi.dll beside the app's executable.
cmake_minimum_required(VERSION 3.18)
project(zeconnect_wallet_library LANGUAGES CXX)

include("${CMAKE_CURRENT_SOURCE_DIR}/../native/desktop.cmake")
zeconnect_native(windows zeconnect_ffi.dll library)
set(zeconnect_wallet_bundled_libraries "${library}" PARENT_SCOPE)
