cmake_minimum_required(VERSION 3.20)
project(sha384_mbedtls CXX)
set(CMAKE_CXX_STANDARD 20)
# sha384_mbedtls3.cpp / sha384_psa.cpp / not_sha384.cpp target Mbed TLS 3.6; sha384_mbedtls2.cpp targets 2.28 (_ret API).
find_package(MbedTLS 3.6 REQUIRED)
add_library(sha384_mbedtls OBJECT sha384_mbedtls3.cpp sha384_psa.cpp not_sha384.cpp)
target_link_libraries(sha384_mbedtls PRIVATE MbedTLS::mbedcrypto MbedTLS::mbedtls)
