# Cross-compiles curl 8.11.1 (HTTP only, static) with the mbedTLS TLS backend for the current Android ABI and
# defines the CURL::libcurl target that src_QobuzApi's bounded transport requires. Include it BEFORE add_subdirectory()
# of src_QobuzApi (or of any repository that does):
#     include(<path>/test_QobuzApi/android_example/cmake/ArcAndroidCurl.cmake)
# There is no trust store on Android: the application passes a PEM bundle through QobuzApiService::Config::ca_bundle_path.
if(TARGET CURL::libcurl)
    return()
endif()
include(ExternalProject)

# Windows backslash paths in the toolchain would be read as escape sequences.
file(TO_CMAKE_PATH "${CMAKE_TOOLCHAIN_FILE}" ARC_ANDROID_TOOLCHAIN_FILE)
file(TO_CMAKE_PATH "${ANDROID_NDK}" ARC_ANDROID_NDK_PATH)

# mbedTLS: the TLS backend (far simpler to cross-compile than OpenSSL).
set(MBEDTLS_VERSION "3.6.5")
set(MBEDTLS_URL "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2")
set(MBEDTLS_INSTALL_DIR "${CMAKE_CURRENT_BINARY_DIR}/mbedtls-install")

ExternalProject_Add(
    mbedtls_ext
    URL               ${MBEDTLS_URL}
    CMAKE_ARGS
        -DCMAKE_TOOLCHAIN_FILE=${ARC_ANDROID_TOOLCHAIN_FILE}
        -DANDROID_ABI=${ANDROID_ABI}
        -DANDROID_PLATFORM=${ANDROID_PLATFORM}
        -DANDROID_NDK=${ARC_ANDROID_NDK_PATH}
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_INSTALL_PREFIX=${MBEDTLS_INSTALL_DIR}
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -DENABLE_TESTING=OFF
        -DENABLE_PROGRAMS=OFF
        -DGEN_FILES=OFF
    BUILD_BYPRODUCTS
        ${MBEDTLS_INSTALL_DIR}/lib/libmbedtls.a
        ${MBEDTLS_INSTALL_DIR}/lib/libmbedx509.a
        ${MBEDTLS_INSTALL_DIR}/lib/libmbedcrypto.a
    LOG_DOWNLOAD ON
    LOG_CONFIGURE ON
    LOG_BUILD ON
)

file(MAKE_DIRECTORY ${MBEDTLS_INSTALL_DIR}/include)
file(MAKE_DIRECTORY ${MBEDTLS_INSTALL_DIR}/lib)

foreach(lib mbedtls mbedx509 mbedcrypto)
    add_library(arc_android_${lib} STATIC IMPORTED GLOBAL)
    add_dependencies(arc_android_${lib} mbedtls_ext)
    set_target_properties(arc_android_${lib} PROPERTIES
        IMPORTED_LOCATION ${MBEDTLS_INSTALL_DIR}/lib/lib${lib}.a
        INTERFACE_INCLUDE_DIRECTORIES ${MBEDTLS_INSTALL_DIR}/include
    )
endforeach()

set(CURL_VERSION "8.11.1")
set(CURL_URL "https://curl.se/download/curl-${CURL_VERSION}.tar.gz")
set(CURL_INSTALL_DIR "${CMAKE_CURRENT_BINARY_DIR}/curl-install")

ExternalProject_Add(
    curl_ext
    URL               ${CURL_URL}
    DEPENDS           mbedtls_ext
    CMAKE_ARGS
        -DCMAKE_TOOLCHAIN_FILE=${ARC_ANDROID_TOOLCHAIN_FILE}
        -DANDROID_ABI=${ANDROID_ABI}
        -DANDROID_PLATFORM=${ANDROID_PLATFORM}
        -DANDROID_NDK=${ARC_ANDROID_NDK_PATH}
        -DCMAKE_BUILD_TYPE=Release
        -DCMAKE_INSTALL_PREFIX=${CURL_INSTALL_DIR}
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        # Let curl's find modules see the mbedTLS prefix despite the NDK toolchain restricting searches to the sysroot.
        -DCMAKE_FIND_ROOT_PATH=${MBEDTLS_INSTALL_DIR}
        -DBUILD_SHARED_LIBS=OFF
        -DBUILD_STATIC_LIBS=ON
        -DBUILD_CURL_EXE=OFF
        -DBUILD_TESTING=OFF
        -DBUILD_EXAMPLES=OFF
        -DBUILD_LIBCURL_DOCS=OFF
        -DBUILD_MISC_DOCS=OFF
        -DENABLE_CURL_MANUAL=OFF
        -DHTTP_ONLY=ON
        -DCURL_USE_MBEDTLS=ON
        -DCURL_USE_OPENSSL=OFF
        -DMBEDTLS_INCLUDE_DIR=${MBEDTLS_INSTALL_DIR}/include
        -DMBEDTLS_INCLUDE_DIRS=${MBEDTLS_INSTALL_DIR}/include
        -DMBEDTLS_LIBRARY=${MBEDTLS_INSTALL_DIR}/lib/libmbedtls.a
        -DMBEDX509_LIBRARY=${MBEDTLS_INSTALL_DIR}/lib/libmbedx509.a
        -DMBEDCRYPTO_LIBRARY=${MBEDTLS_INSTALL_DIR}/lib/libmbedcrypto.a
        -DCURL_USE_LIBPSL=OFF
        -DCURL_USE_LIBSSH2=OFF
        -DCURL_BROTLI=OFF
        -DCURL_ZSTD=OFF
        -DCURL_ZLIB=ON
        -DUSE_NGHTTP2=OFF
        -DUSE_LIBIDN2=OFF
        -DCURL_DISABLE_NTLM=ON
        -DCURL_CA_BUNDLE=none
        -DCURL_CA_PATH=none
    BUILD_BYPRODUCTS ${CURL_INSTALL_DIR}/lib/libcurl.a
    LOG_DOWNLOAD ON
    LOG_CONFIGURE ON
    LOG_BUILD ON
)

file(MAKE_DIRECTORY ${CURL_INSTALL_DIR}/include)
file(MAKE_DIRECTORY ${CURL_INSTALL_DIR}/lib)

find_library(ARC_ANDROID_Z_LIB z)
find_library(ARC_ANDROID_LOG_LIB log)

add_library(CURL::libcurl STATIC IMPORTED GLOBAL)
add_dependencies(CURL::libcurl curl_ext)
set_target_properties(CURL::libcurl PROPERTIES
    IMPORTED_LOCATION ${CURL_INSTALL_DIR}/lib/libcurl.a
    INTERFACE_INCLUDE_DIRECTORIES ${CURL_INSTALL_DIR}/include
    INTERFACE_COMPILE_DEFINITIONS CURL_STATICLIB
    INTERFACE_LINK_LIBRARIES "arc_android_mbedtls;arc_android_mbedx509;arc_android_mbedcrypto;${ARC_ANDROID_Z_LIB};${ARC_ANDROID_LOG_LIB}"
)
