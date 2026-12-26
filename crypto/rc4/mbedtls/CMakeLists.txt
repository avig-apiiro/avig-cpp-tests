cmake_minimum_required(VERSION 3.20)
project(rc4_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# Needs Mbed TLS 2.28 LTS: ARC4 was removed in 3.0.
find_package(MbedTLS 2.28 EXACT REQUIRED)
add_library(rc4_mbedtls OBJECT rc4_mbedtls.cpp not_rc4.cpp)
target_link_libraries(rc4_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedtls)
