# Bundles libzeconnect_ffi.so into the app's lib/ directory.
cmake_minimum_required(VERSION 3.18)
project(zeconnect_wallet_library LANGUAGES CXX)

include("${CMAKE_CURRENT_SOURCE_DIR}/../native/desktop.cmake")
zeconnect_native(linux libzeconnect_ffi.so library)
set(zeconnect_wallet_bundled_libraries "${library}" PARENT_SCOPE)
