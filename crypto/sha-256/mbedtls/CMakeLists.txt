cmake_minimum_required(VERSION 3.20)
project(sha256_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# Mbed TLS 3.6 LTS: sha256_mbedtls.cpp, sha256_psa.cpp, not_sha256.cpp.
find_package(MbedTLS 3.6 REQUIRED)
add_library(sha256_mbedtls OBJECT sha256_mbedtls.cpp sha256_psa.cpp not_sha256.cpp)
target_link_libraries(sha256_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedx509 MbedTLS::mbedtls)
# sha256_mbedtls2.cpp needs Mbed TLS 2.28 (mbedtls_sha256_*_ret); sha256_psa.cpp also builds against
# TF-PSA-Crypto 1.x (Mbed TLS 4), where mbedtls/sha256.h is private and PSA is the public hash API.
