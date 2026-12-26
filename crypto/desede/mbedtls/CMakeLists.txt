cmake_minimum_required(VERSION 3.20)
project(desede_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# Mbed TLS 2.x / 3.x only: DES and 3DES were removed in 4.0.
find_package(MbedTLS 3 REQUIRED)
add_library(desede_mbedtls OBJECT desede_mbedtls_des3.cpp desede_mbedtls_cipher_psa.cpp not_desede.cpp)
target_link_libraries(desede_mbedtls PRIVATE MbedTLS::mbedcrypto)
