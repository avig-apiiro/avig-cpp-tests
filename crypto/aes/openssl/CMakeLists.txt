cmake_minimum_required(VERSION 3.20)
project(aes_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(aes_openssl OBJECT aes_evp_getters.cpp aes_evp_fetch.cpp aes_lowlevel_deprecated.cpp not_aes.cpp)
target_link_libraries(aes_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# aes_boringssl_aead.cpp needs BoringSSL headers instead of OpenSSL: build it separately against BoringSSL.
