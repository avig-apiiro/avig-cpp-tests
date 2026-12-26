cmake_minimum_required(VERSION 3.20)
project(blowfish_botan CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN3 REQUIRED IMPORTED_TARGET botan-3)
add_library(blowfish_botan3 OBJECT blowfish_botan3.cpp blowfish_botan_ffi.cpp not_blowfish.cpp)
target_link_libraries(blowfish_botan3 PRIVATE PkgConfig::BOTAN3)
# blowfish_botan2_legacy.cpp needs Botan 2.19 (pkg-config botan-2, C++17); build it in a separate tree.
