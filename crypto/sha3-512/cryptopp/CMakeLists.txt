cmake_minimum_required(VERSION 3.20)
project(sha3_512_cryptopp CXX)
set(CMAKE_CXX_STANDARD 20)
# Crypto++ ships no CMake config upstream; distros provide pkg-config (libcrypto++ on Debian/Ubuntu, cryptopp elsewhere).
find_package(PkgConfig REQUIRED)
pkg_search_module(CRYPTOPP REQUIRED IMPORTED_TARGET libcrypto++ cryptopp)
add_library(sha3_512_cryptopp OBJECT sha3_512_cryptopp.cpp not_sha3_512.cpp)
target_link_libraries(sha3_512_cryptopp PRIVATE PkgConfig::CRYPTOPP)
