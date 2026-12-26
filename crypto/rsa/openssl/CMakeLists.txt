cmake_minimum_required(VERSION 3.20)
project(rsa_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(rsa_openssl OBJECT
  rsa_evp_keygen.cpp rsa_evp_encrypt.cpp rsa_evp_sign.cpp rsa_keyload.cpp rsa_lowlevel_deprecated.cpp not_rsa.cpp)
target_link_libraries(rsa_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# rsa_evp_sign.cpp uses EVP_PKEY_sign_message_init (OpenSSL 3.4+).
# rsa_boringssl.cpp needs BoringSSL headers instead of OpenSSL: build it separately against BoringSSL.
