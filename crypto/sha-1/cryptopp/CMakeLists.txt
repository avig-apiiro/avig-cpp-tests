cmake_minimum_required(VERSION 3.20)
project(sha1_cryptopp CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
# Debian/Ubuntu: libcrypto++ (headers under crypto++/ with a cryptopp/ compat symlink); Homebrew/vcpkg: cryptopp.
pkg_search_module(CRYPTOPP REQUIRED IMPORTED_TARGET libcryptopp libcrypto++ cryptopp)
add_library(sha1_cryptopp OBJECT sha1_cryptopp.cpp sha1_cryptopp_legacy.cpp not_sha1.cpp)
target_link_libraries(sha1_cryptopp PRIVATE PkgConfig::CRYPTOPP)
