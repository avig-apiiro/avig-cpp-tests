cmake_minimum_required(VERSION 3.20)
project(chacha20poly1305_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# Mbed TLS 3.6 LTS. With Mbed TLS 4.x only psa_chachapoly.cpp builds (link TF-PSA-Crypto's tfpsacrypto target).
find_package(MbedTLS 3.6 REQUIRED)
add_library(chacha20poly1305_mbedtls OBJECT chachapoly_mbedtls3.cpp psa_chachapoly.cpp not_chacha20poly1305.cpp)
target_link_libraries(chacha20poly1305_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedtls)
