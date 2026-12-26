cmake_minimum_required(VERSION 3.20)
project(shake128_wolfssl CXX)
set(CMAKE_CXX_STANDARD 20)
# Needs a wolfSSL >= 5.9.4 built with --enable-shake128 --enable-shake256 --enable-sha3 --enable-kmac --enable-opensslextra.
find_package(PkgConfig REQUIRED)
pkg_check_modules(WOLFSSL REQUIRED IMPORTED_TARGET wolfssl>=5.9.4)
add_library(shake128_wolfssl OBJECT shake128_wolfssl.cpp not_shake128.cpp)
target_link_libraries(shake128_wolfssl PRIVATE PkgConfig::WOLFSSL)
