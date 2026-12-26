cmake_minimum_required(VERSION 3.20)
project(chacha20_botan CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN3 REQUIRED IMPORTED_TARGET botan-3)
add_library(chacha20_botan3 OBJECT chacha20_botan3.cpp chacha20_botan_ffi.cpp not_chacha20.cpp)
target_link_libraries(chacha20_botan3 PRIVATE PkgConfig::BOTAN3)
# chacha20_botan2.cpp needs Botan 2.x (pkg-config botan-2), where <botan/chacha.h> is public.
