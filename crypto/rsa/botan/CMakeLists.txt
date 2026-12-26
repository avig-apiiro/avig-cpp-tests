cmake_minimum_required(VERSION 3.20)
project(rsa_botan CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN3 REQUIRED IMPORTED_TARGET botan-3)
# rsa_botan3.cpp uses PK_Signature_Options / PK_Encryption_Options (Botan 3.14+).
add_library(rsa_botan3 OBJECT rsa_botan3.cpp rsa_botan_ffi.cpp not_rsa.cpp)
target_link_libraries(rsa_botan3 PRIVATE PkgConfig::BOTAN3)
# rsa_botan2_legacy.cpp targets Botan 2.19 (pkg-config botan-2, C++17); build it separately.
