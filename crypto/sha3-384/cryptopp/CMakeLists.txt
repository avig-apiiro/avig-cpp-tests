cmake_minimum_required(VERSION 3.20)
project(sha3_384_cryptopp CXX)
set(CMAKE_CXX_STANDARD 20)
# Crypto++ ships no CMake config upstream; distros provide pkg-config (libcrypto++ on Debian/Ubuntu, cryptopp elsewhere).
find_package(PkgConfig REQUIRED)
pkg_search_module(CRYPTOPP REQUIRED IMPORTED_TARGET libcrypto++ cryptopp)
add_library(sha3_384_cryptopp OBJECT sha3_384_cryptopp.cpp not_sha3_384.cpp)
target_link_libraries(sha3_384_cryptopp PRIVATE PkgConfig::CRYPTOPP)
