cmake_minimum_required(VERSION 3.20)
project(ec_botan CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN3 REQUIRED IMPORTED_TARGET botan-3>=3.14)
# ec_botan3.cpp needs Botan 3.14+ for botan/hpke.h; ec_botan_ffi.cpp needs 3.8+ for botan_ec_group_*;
# ecdsa_botan3.cpp needs 3.10+ for botan_pubkey_load_ecdsa_sec1.
add_library(ec_botan OBJECT ec_botan3.cpp ec_botan_ffi.cpp ecdsa_botan3.cpp not_ec.cpp)
target_link_libraries(ec_botan PRIVATE PkgConfig::BOTAN3)
# ec_botan2_legacy.cpp targets Botan 2.x (pkg-config botan-2, C++17); build it in a separate project.
