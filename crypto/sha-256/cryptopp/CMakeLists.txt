cmake_minimum_required(VERSION 3.20)
project(sha256_cryptopp CXX)
set(CMAKE_CXX_STANDARD 20)
# Crypto++ ships no CMake config upstream; distros provide pkg-config (libcrypto++ on Debian/Ubuntu, cryptopp elsewhere).
find_package(PkgConfig REQUIRED)
pkg_search_module(CRYPTOPP REQUIRED IMPORTED_TARGET libcrypto++ cryptopp)
add_library(sha256_cryptopp OBJECT sha256_cryptopp.cpp not_sha256.cpp)
target_link_libraries(sha256_cryptopp PRIVATE PkgConfig::CRYPTOPP)
