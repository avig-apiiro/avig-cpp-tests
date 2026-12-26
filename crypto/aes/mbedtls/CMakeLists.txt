cmake_minimum_required(VERSION 3.20)
project(aes_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# aes_mbedtls_legacy.cpp, aes_mbedtls_psa.cpp, not_aes.cpp: Mbed TLS 3.6 LTS.
# aes_mbedtls4_kw.cpp (and aes_mbedtls_psa.cpp): Mbed TLS 4.x / TF-PSA-Crypto 1.x.
find_package(MbedTLS REQUIRED)
add_library(aes_mbedtls OBJECT aes_mbedtls_legacy.cpp aes_mbedtls_psa.cpp not_aes.cpp)
target_link_libraries(aes_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedtls)
