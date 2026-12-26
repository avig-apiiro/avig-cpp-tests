cmake_minimum_required(VERSION 3.20)
project(dh_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# dh_mbedtls_dhm.cpp and not_dh.cpp: Mbed TLS 3.6 LTS only (dhm.h was removed in 4.x).
# dh_mbedtls_psa.cpp: Mbed TLS 3.6 and Mbed TLS 4.x / TF-PSA-Crypto 1.x.
find_package(MbedTLS REQUIRED)
add_library(dh_mbedtls OBJECT dh_mbedtls_dhm.cpp dh_mbedtls_psa.cpp not_dh.cpp)
target_link_libraries(dh_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedtls)
