cmake_minimum_required(VERSION 3.20)
project(rc4_cryptopp CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(CRYPTOPP REQUIRED IMPORTED_TARGET libcrypto++)
add_library(rc4_cryptopp OBJECT rc4_cryptopp.cpp rc4_cryptopp_noweak.cpp not_rc4.cpp)
target_link_libraries(rc4_cryptopp PRIVATE PkgConfig::CRYPTOPP)
# rc4_cryptopp_noweak.cpp intentionally triggers arc4.h's "weak algorithm" #warning.
