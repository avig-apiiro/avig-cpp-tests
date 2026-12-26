cmake_minimum_required(VERSION 3.20)
project(blowfish_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# Blowfish exists only in Mbed TLS 2.x (removed in 3.0).
find_package(MbedTLS 2.28 EXACT REQUIRED)
add_library(blowfish_mbedtls OBJECT blowfish_mbedtls2.cpp not_blowfish.cpp)
target_link_libraries(blowfish_mbedtls PRIVATE MbedTLS::mbedcrypto)
