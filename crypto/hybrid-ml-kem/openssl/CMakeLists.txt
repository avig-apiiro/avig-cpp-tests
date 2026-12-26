cmake_minimum_required(VERSION 3.20)
project(hybrid_ml_kem_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.5 REQUIRED)
add_library(hybrid_ml_kem_openssl OBJECT hybrid_tls_groups.cpp hybrid_evp_kem.cpp hybrid_oqsprovider.cpp not_hybrid_ml_kem.cpp)
target_link_libraries(hybrid_ml_kem_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# hybrid_oqsprovider.cpp also needs oqs-provider installed at run time (OSSL_PROVIDER_load "oqsprovider"), not at build time.
