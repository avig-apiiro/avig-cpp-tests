cmake_minimum_required(VERSION 3.20)
project(sha512_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(sha512_openssl OBJECT sha512_evp.cpp sha512_lowlevel.cpp sha512_mac_kdf.cpp not_sha512.cpp)
target_link_libraries(sha512_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# SHA512_Init/Update/Final/Transform, SHA384_*, HMAC_CTX and EC_KEY_new_by_curve_name are OSSL_DEPRECATEDIN_3_0.
target_compile_options(sha512_openssl PRIVATE -Wno-deprecated-declarations)
