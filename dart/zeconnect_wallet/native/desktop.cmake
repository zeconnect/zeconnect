# zeconnect_native(<platform> <library> <out>)
#
# The zeconnect_ffi library for a Linux or Windows app, so that an app gets
# it by depending on the package. <platform> is linux or windows, <library>
# the file's name, <out> the variable its path is stored in.
#
# By default: zeconnect-native-<platform>-<version>.<tar.gz|zip> of the GitHub
# release `zeconnect_wallet-v<version>` (<version> is pubspec.yaml's),
# accepted only when its SHA-256 is the one SHA256SUMS pins, and kept in the
# app's build directory. ZECONNECT_NATIVE_BASE_URL fetches the same pinned
# archive from another location. ZECONNECT_NATIVE_DIR takes
# <dir>/<platform>/<arch>/<library> instead (no download, no hash), as
# `ffi/tools/build-native.sh stage` stages it. Both are environment variables.
cmake_minimum_required(VERSION 3.18)

function(zeconnect_native platform library out)
  if("${FLUTTER_TARGET_PLATFORM}" MATCHES "-arm64$")
    set(arch "aarch64")
  elseif("${FLUTTER_TARGET_PLATFORM}" MATCHES "-x64$")
    set(arch "x86_64")
  else()
    message(FATAL_ERROR "zeconnect_wallet: no library for '${FLUTTER_TARGET_PLATFORM}'")
  endif()
  set(inside "${platform}/${arch}/${library}")

  set(local "$ENV{ZECONNECT_NATIVE_DIR}")
  if(NOT "${local}" STREQUAL "")
    file(TO_CMAKE_PATH "${local}" local)
    if(NOT EXISTS "${local}/${inside}")
      message(FATAL_ERROR "zeconnect_wallet: ZECONNECT_NATIVE_DIR=${local} holds no ${inside}")
    endif()
    set(${out} "${local}/${inside}" PARENT_SCOPE)
    return()
  endif()

  set(pkg "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/..")
  file(STRINGS "${pkg}/pubspec.yaml" version REGEX "^version:")
  string(REGEX REPLACE "^version:[ \t]*([0-9A-Za-z.+-]+).*$" "\\1" version "${version}")
  if("${version}" STREQUAL "")
    message(FATAL_ERROR "zeconnect_wallet: no version in pubspec.yaml")
  endif()
  if("${platform}" STREQUAL "windows")
    set(name "zeconnect-native-${platform}-${version}.zip")
  else()
    set(name "zeconnect-native-${platform}-${version}.tar.gz")
  endif()

  set(pins "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/SHA256SUMS")
  if(NOT EXISTS "${pins}")
    message(FATAL_ERROR "zeconnect_wallet: missing ${pins}, which pins the native libraries' SHA-256")
  endif()
  set(want "")
  file(STRINGS "${pins}" lines)
  foreach(line IN LISTS lines)
    # Two tests: if() expands every ${} before it matches.
    if("${line}" MATCHES "^([0-9a-f]+) [ *]([^ ]+)$")
      if("${CMAKE_MATCH_2}" STREQUAL "${name}")
        set(want "${CMAKE_MATCH_1}")
      endif()
    endif()
  endforeach()
  string(LENGTH "${want}" length)
  if(NOT length EQUAL 64)
    message(FATAL_ERROR
      "zeconnect_wallet: no SHA-256 for ${name} in ${pins}: this version has no "
      "${platform} library to download. Build it from source (REFERENCE.md) and set "
      "ZECONNECT_NATIVE_DIR.")
  endif()

  set(base "$ENV{ZECONNECT_NATIVE_BASE_URL}")
  if("${base}" STREQUAL "")
    set(base "https://github.com/zeconnect/zeconnect/releases/download/zeconnect_wallet-v${version}")
  endif()
  string(REGEX REPLACE "/+$" "" base "${base}")
  set(dir "${CMAKE_BINARY_DIR}/zeconnect-native/${want}")
  set(archive "${dir}/${name}")
  set(got "")
  if(EXISTS "${archive}")
    file(SHA256 "${archive}" got)
  endif()
  if(NOT "${got}" STREQUAL "${want}")
    file(DOWNLOAD "${base}/${name}" "${archive}.part" STATUS status TLS_VERIFY ON
      INACTIVITY_TIMEOUT 60)
    list(GET status 0 code)
    if(NOT code EQUAL 0)
      file(REMOVE "${archive}.part")
      message(FATAL_ERROR "zeconnect_wallet: cannot download ${base}/${name}: ${status}")
    endif()
    file(SHA256 "${archive}.part" got)
    if(NOT "${got}" STREQUAL "${want}")
      file(REMOVE "${archive}.part")
      message(FATAL_ERROR
        "zeconnect_wallet: SHA-256 mismatch for ${name} from ${base}: expected ${want} "
        "(${pins}), got ${got}; the archive is refused")
    endif()
    file(RENAME "${archive}.part" "${archive}")
  endif()
  # Unpacked from the verified archive on every configure.
  file(REMOVE_RECURSE "${dir}/unpacked")
  file(ARCHIVE_EXTRACT INPUT "${archive}" DESTINATION "${dir}/unpacked")
  if(NOT EXISTS "${dir}/unpacked/${inside}")
    message(FATAL_ERROR "zeconnect_wallet: ${name} holds no ${inside}")
  endif()
  set(${out} "${dir}/unpacked/${inside}" PARENT_SCOPE)
endfunction()
