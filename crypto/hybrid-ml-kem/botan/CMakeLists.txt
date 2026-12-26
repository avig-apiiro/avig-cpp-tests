cmake_minimum_required(VERSION 3.20)
project(hybrid_ml_kem_botan CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN REQUIRED IMPORTED_TARGET botan-3>=3.8)
add_library(hybrid_ml_kem_botan OBJECT hybrid_tls_policy_botan.cpp not_hybrid_ml_kem.cpp)
target_link_libraries(hybrid_ml_kem_botan PRIVATE PkgConfig::BOTAN)
# hybrid_tls_policy_botan_legacy.cpp needs Botan 3.6 or 3.7 (Kyber round-3 hybrids were removed in 3.8).
