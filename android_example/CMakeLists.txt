cmake_minimum_required(VERSION 3.22.1)
project(kobuzapi_android LANGUAGES C CXX)

# src_QobuzApi is a sibling repository of test_QobuzApi (in an app it is the
# submodule folder named src_QobuzApi). Android has no system curl/TLS:
# include the ArchiveEngine cross-build recipe before adding the library so
# arc_net finds CURL::libcurl. There is no trust store on Android; the app must
# extract cacert.pem and pass its path to Kobuzapi.create().
set(KOBUZAPI_SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../../src_QobuzApi)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/ArcAndroidCurl.cmake)

add_subdirectory(${KOBUZAPI_SRC_DIR} ${CMAKE_CURRENT_BINARY_DIR}/kobuzapi_core)

find_library(log-lib log)
find_package(Threads REQUIRED)

add_library(kobuzapi SHARED kobuzapi_jni.cpp)

# Release-only optimizations matching the engine: thin LTO, hidden symbols,
# dead-code stripping.
target_compile_options(kobuzapi PRIVATE
    $<$<CONFIG:Release>:-O3 -flto=thin -fvisibility=hidden -fvisibility-inlines-hidden -ffunction-sections -fdata-sections -fomit-frame-pointer>
)
target_link_options(kobuzapi PRIVATE
    $<$<CONFIG:Release>:-flto=thin -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--strip-all>
)

target_link_libraries(kobuzapi kobuzapi_core Threads::Threads ${log-lib})
