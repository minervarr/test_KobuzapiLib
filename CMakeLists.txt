# test_QobuzApi: tests of the kobuzapi_core library (QobuzApi).
# The library lives in a SIBLING repository (src_QobuzApi); the documentation in doc_QobuzApi.
# Tests (no network, no Android device, no hardware): core build/header checks,
# modern signing, crypto primitives, protocol client flows with a fake
# transport, DASH segment/key decryption, MP4/FLAC/MP3 tagging, model parsing,
# .env credentials, auth state and credential refresh.
# The developer live-validation tool (qobuzapi_live_validate) needs real
# credentials supplied at runtime. android_example/ builds the JNI Android
# library with the installed SDK/NDK (see doc_QobuzApi/manual.tex).
#
# Needs: a C++17 compiler, system libcurl (CURL::libcurl), and the engine
# submodule populated in src_QobuzApi (git submodule update --init). Tagging is
# implemented without third-party libraries (FLAC/MP3 via arc_tag, MP4 native).
#
#   (or scripts/linux/build.sh)
#   cmake -S test_QobuzApi -B build -G Ninja && cmake --build build && ctest --test-dir build
cmake_minimum_required(VERSION 3.22.1)
project(qobuzapi_tests LANGUAGES C CXX)

set(QOBUZAPI_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../src_QobuzApi" CACHE PATH
    "Path of the QobuzApi library repository (src_QobuzApi)")
set(QOBUZAPI_DOC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../doc_QobuzApi" CACHE PATH
    "Path of the QobuzApi documentation repository (doc_QobuzApi); informational only")
get_filename_component(QOBUZAPI_SRC_DIR "${QOBUZAPI_SRC_DIR}" ABSOLUTE BASE_DIR "${CMAKE_BINARY_DIR}")
get_filename_component(QOBUZAPI_DOC_DIR "${QOBUZAPI_DOC_DIR}" ABSOLUTE BASE_DIR "${CMAKE_BINARY_DIR}")

if(NOT EXISTS "${QOBUZAPI_SRC_DIR}/CMakeLists.txt")
  message(FATAL_ERROR
    "test_QobuzApi: the library (src_QobuzApi) was not found at '${QOBUZAPI_SRC_DIR}'.\n"
    "Clone/place src_QobuzApi next to test_QobuzApi, or pass -DQOBUZAPI_SRC_DIR=/path/to/src_QobuzApi.")
endif()
if(NOT EXISTS "${QOBUZAPI_SRC_DIR}/third_party/src_ArchiveEngine/CMakeLists.txt")
  message(FATAL_ERROR
    "test_QobuzApi: the engine submodule is empty at '${QOBUZAPI_SRC_DIR}/third_party/src_ArchiveEngine'.\n"
    "Run: git -C ${QOBUZAPI_SRC_DIR} submodule update --init")
endif()
if(NOT EXISTS "${QOBUZAPI_DOC_DIR}/manual.tex")
  message(STATUS "test_QobuzApi: doc_QobuzApi/manual.tex not found at '${QOBUZAPI_DOC_DIR}' (no test needs it).")
endif()

# The tests rely on assert()-style checks of their own (tests/check.hh) but default to Debug like the other splits.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "" FORCE)
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# src_QobuzApi's arc_net needs CURL::libcurl; on desktop arc_net finds the
# system libcurl itself, but a consumer may provide CURL::libcurl before adding
# the subdirectory (required on Android). Keeping find_package here makes the
# desktop requirement explicit.
find_package(CURL REQUIRED)

add_subdirectory("${QOBUZAPI_SRC_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/kobuzapi")

# Every public header must compile on its own (one translation unit per header).
set(KC_HEADERS
  api/curl_http.hh api/requests.hh api/service.hh core/credentials.hh core/errors.hh core/json.hh core/models.hh
  core/signing.hh download/download.hh metadata/config.hh metadata/embedder.hh metadata/extractor.hh
  metadata/mp4_tag.hh metadata/performers.hh)
set(KC_HDR_SRCS "")
foreach(h ${KC_HEADERS})
  string(REPLACE "/" "_" stem "${h}")
  set(f "${CMAKE_CURRENT_BINARY_DIR}/hdr/${stem}.cc")
  file(GENERATE OUTPUT "${f}" CONTENT "#include \"${h}\"\nint main() { return 0; }\n")
  list(APPEND KC_HDR_SRCS "${f}")
endforeach()
add_library(kc_headers_check OBJECT ${KC_HDR_SRCS})
target_link_libraries(kc_headers_check PRIVATE kobuzapi_core)
# each generated file defines main(): they are compiled, never linked together.

enable_testing()

# 1. The library itself compiles and links (cmake --build of the target; nothing is written into src_).
add_test(NAME kobuzapi_core_build
         COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target kobuzapi_core)
add_test(NAME kobuzapi_headers_selfcontained
         COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target kc_headers_check)

# 2. Unit tests of the pure logic.
foreach(t signing performers errors_config json env crypto streaming auth mp4_tag protocol)
  add_executable(kc_${t}_test tests/${t}_test.cc)
  target_link_libraries(kc_${t}_test PRIVATE kobuzapi_core)
  target_include_directories(kc_${t}_test PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/tests
      ${QOBUZAPI_SRC_DIR}/core/proto/include)
endforeach()
add_test(NAME kc_signing_test      COMMAND kc_signing_test)
add_test(NAME kc_performers_test   COMMAND kc_performers_test)
add_test(NAME kc_errors_config_test COMMAND kc_errors_config_test)
add_test(NAME kc_json_test         COMMAND kc_json_test)
add_test(NAME kc_env_test          COMMAND kc_env_test "${CMAKE_CURRENT_BINARY_DIR}/env_work")
add_test(NAME kc_crypto_test       COMMAND kc_crypto_test)
add_test(NAME kc_streaming_test    COMMAND kc_streaming_test)
add_test(NAME kc_auth_test         COMMAND kc_auth_test "${CMAKE_CURRENT_BINARY_DIR}/auth_work")
add_test(NAME kc_mp4_tag_test      COMMAND kc_mp4_tag_test "${CMAKE_CURRENT_BINARY_DIR}/mp4_work")
add_test(NAME kc_protocol_test     COMMAND kc_protocol_test)

# Developer live-validation tool (not a CTest test: it needs network and real
# credentials supplied at runtime via --credentials FILE or QOBUZ_CREDENTIALS).
add_executable(qobuzapi_live_validate tools/live_validate.cpp)
target_link_libraries(qobuzapi_live_validate PRIVATE kobuzapi_core)
if(NOT MSVC)
  target_compile_options(qobuzapi_live_validate PRIVATE -Wall -Wextra)
endif()
