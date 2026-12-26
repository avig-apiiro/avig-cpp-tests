cmake_minimum_required(VERSION 3.20)
project(sha512_256_wolfssl CXX)
set(CMAKE_CXX_STANDARD 20)
# wolfSSL built with --enable-sha512 (default) and --enable-opensslextra for the compat-layer functions.
find_package(PkgConfig REQUIRED)
pkg_check_modules(WOLFSSL REQUIRED IMPORTED_TARGET wolfssl)
add_library(sha512_256_wolfssl OBJECT sha512_256_wolfcrypt.cpp not_sha512_256.cpp)
target_link_libraries(sha512_256_wolfssl PRIVATE PkgConfig::WOLFSSL)
