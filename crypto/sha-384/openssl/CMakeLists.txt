cmake_minimum_required(VERSION 3.20)
project(sha384_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(sha384_openssl OBJECT sha384_evp.cpp sha384_lowlevel.cpp sha384_mac_kdf.cpp not_sha384.cpp)
target_link_libraries(sha384_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# SHA384_Init/Update/Final, SHA512_*, HMAC_CTX and EC_KEY_new_by_curve_name are OSSL_DEPRECATEDIN_3_0.
target_compile_options(sha384_openssl PRIVATE -Wno-deprecated-declarations)
