cmake_minimum_required(VERSION 3.20)
project(ec_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# Mbed TLS 3.6 LTS: legacy mbedtls/ecdh.h + PSA. Mbed TLS 4.x / TF-PSA-Crypto 1.x: PSA only (build ec_mbedtls_psa.cpp and ecdsa_mbedtls_psa.cpp alone).
find_package(MbedTLS 3.6 REQUIRED)
add_library(ec_mbedtls OBJECT ec_mbedtls_legacy.cpp ec_mbedtls_psa.cpp ecdsa_mbedtls_legacy.cpp ecdsa_mbedtls_psa.cpp not_ec.cpp)
target_link_libraries(ec_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedtls)
