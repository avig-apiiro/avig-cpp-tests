cmake_minimum_required(VERSION 3.20)
project(ec_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
# 3.2+ for HPKE / DHKEM; 3.4+ for EVP_PKEY_sign_message_init in ecdsa_openssl.cpp.
find_package(OpenSSL 3.4 REQUIRED)
add_library(ec_openssl OBJECT ec_evp_xdh.cpp ec_evp_ecdh.cpp ec_hpke.cpp ec_lowlevel_deprecated.cpp ecdsa_openssl.cpp not_ec.cpp)
target_link_libraries(ec_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# ec_boringssl.cpp needs BoringSSL headers instead of OpenSSL: build it separately against BoringSSL.
