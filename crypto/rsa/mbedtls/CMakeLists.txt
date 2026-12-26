cmake_minimum_required(VERSION 3.20)
project(rsa_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# rsa_mbedtls_legacy.cpp, rsa_mbedtls_pk.cpp, rsa_mbedtls_psa.cpp, not_rsa.cpp: Mbed TLS 3.6 LTS.
# rsa_mbedtls4_pk.cpp (and rsa_mbedtls_psa.cpp): Mbed TLS 4.x / TF-PSA-Crypto 1.x; build separately.
find_package(MbedTLS REQUIRED)
add_library(rsa_mbedtls OBJECT rsa_mbedtls_legacy.cpp rsa_mbedtls_pk.cpp rsa_mbedtls_psa.cpp not_rsa.cpp)
target_link_libraries(rsa_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedtls)
