cmake_minimum_required(VERSION 3.20)
project(salsa20_botan CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
# Botan 3: salsa20_botan3.cpp, salsa20_botan_ffi.cpp, not_salsa20.cpp (minus the Botan 2 salsa20.h parts).
# Botan 2: salsa20_botan2.cpp (botan/salsa20.h is internal in Botan 3).
pkg_check_modules(BOTAN REQUIRED IMPORTED_TARGET botan-3)
add_library(salsa20_botan OBJECT salsa20_botan3.cpp salsa20_botan_ffi.cpp)
target_link_libraries(salsa20_botan PRIVATE PkgConfig::BOTAN)
