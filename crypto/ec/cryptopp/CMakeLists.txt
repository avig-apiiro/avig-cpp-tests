cmake_minimum_required(VERSION 3.20)
project(ec_cryptopp CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
# Debian/Ubuntu ship libcrypto++.pc, Homebrew/vcpkg ship libcryptopp.pc
pkg_search_module(CRYPTOPP REQUIRED IMPORTED_TARGET libcryptopp libcrypto++)
add_library(ec_cryptopp OBJECT ec_cryptopp.cpp ecdsa_cryptopp.cpp not_ec.cpp)
target_link_libraries(ec_cryptopp PRIVATE PkgConfig::CRYPTOPP)
