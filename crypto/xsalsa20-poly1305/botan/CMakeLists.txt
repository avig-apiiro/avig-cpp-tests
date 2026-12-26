cmake_minimum_required(VERSION 3.20)
project(xsalsa20poly1305_botan CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
# botan/sodium.h needs a Botan built with the "sodium" compat module (on by default).
pkg_check_modules(BOTAN REQUIRED IMPORTED_TARGET botan-3)
add_library(xsalsa20poly1305_botan OBJECT sodium_compat_botan.cpp not_xsalsa20poly1305.cpp)
target_link_libraries(xsalsa20poly1305_botan PRIVATE PkgConfig::BOTAN)
