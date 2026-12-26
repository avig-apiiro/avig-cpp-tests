cmake_minimum_required(VERSION 3.20)
project(mlkem_boringssl CXX)
set(CMAKE_CXX_STANDARD 20)
# Point BORINGSSL_ROOT at a BoringSSL checkout (main, 2025-09 or later) with include/ and a built libcrypto.
set(BORINGSSL_ROOT "" CACHE PATH "BoringSSL source/build root")
add_library(mlkem_boringssl OBJECT mlkem_boringssl.cpp mlkem_boringssl_hpke.cpp not_mlkem.cpp)
target_include_directories(mlkem_boringssl PRIVATE ${BORINGSSL_ROOT}/include)
# mlkem_boringssl_kyber_legacy.cpp needs a 2024-02..2025-08 BoringSSL (openssl/experimental/kyber.h): build separately.
