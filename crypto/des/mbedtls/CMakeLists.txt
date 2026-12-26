cmake_minimum_required(VERSION 3.20)
project(des_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# Mbed TLS 3.x only: DES/3DES and mbedtls/des.h were removed in Mbed TLS 4.0 / TF-PSA-Crypto 1.0.
find_package(MbedTLS 3 REQUIRED)
add_library(des_mbedtls OBJECT des_mbedtls.cpp not_des.cpp)
target_link_libraries(des_mbedtls PRIVATE MbedTLS::mbedcrypto)
