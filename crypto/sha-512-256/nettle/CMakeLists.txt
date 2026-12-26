cmake_minimum_required(VERSION 3.20)
project(sha512_256_nettle CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
# Samples use the Nettle 4.0 digest signature (no length argument).
pkg_check_modules(NETTLE REQUIRED IMPORTED_TARGET nettle>=4.0)
add_library(sha512_256_nettle OBJECT sha512_256_nettle.cpp not_sha512_256.cpp)
target_link_libraries(sha512_256_nettle PRIVATE PkgConfig::NETTLE)
