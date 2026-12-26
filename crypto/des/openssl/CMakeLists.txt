cmake_minimum_required(VERSION 3.20)
project(des_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(des_openssl OBJECT des_evp.cpp des_lowlevel.cpp not_des.cpp)
target_link_libraries(des_openssl PRIVATE OpenSSL::Crypto)
# DES_* low-level functions are OSSL_DEPRECATEDIN_3_0.
target_compile_options(des_openssl PRIVATE -Wno-deprecated-declarations)
# des_boringssl.cpp needs BoringSSL headers (openssl/cipher.h, openssl/nid.h); build it against that tree separately.
