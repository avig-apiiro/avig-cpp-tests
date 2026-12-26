cmake_minimum_required(VERSION 3.20)
project(hybrid_ml_kem_wolfssl CXX)
set(CMAKE_CXX_STANDARD 20)
# Current wolfSSL enables ML-KEM and the IETF hybrids by default. The samples also use
# --enable-experimental --enable-extra-pqc-hybrids (WOLFSSL_EXTRA_PQC_HYBRIDS), --enable-opensslextra, and the Kyber
# round-3 constants in legacy_kyber_hybrids need WOLFSSL_MLKEM_KYBER (--enable-mlkem=...,kyber).
find_package(PkgConfig REQUIRED)
pkg_check_modules(WOLFSSL REQUIRED IMPORTED_TARGET wolfssl)
add_library(hybrid_ml_kem_wolfssl OBJECT hybrid_tls_groups_wolfssl.cpp hybrid_openssl_compat_wolfssl.cpp not_hybrid_ml_kem.cpp)
target_link_libraries(hybrid_ml_kem_wolfssl PRIVATE PkgConfig::WOLFSSL)
