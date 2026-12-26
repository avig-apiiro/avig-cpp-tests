cmake_minimum_required(VERSION 3.20)
project(rc2_cryptopp CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
# Upstream ships libcryptopp.pc; Debian/Ubuntu install headers under crypto++/ and also symlink cryptopp/.
pkg_check_modules(CRYPTOPP REQUIRED IMPORTED_TARGET libcryptopp)
add_library(rc2_cryptopp OBJECT rc2_cryptopp.cpp not_rc2.cpp)
target_link_libraries(rc2_cryptopp PRIVATE PkgConfig::CRYPTOPP)
