cmake_minimum_required(VERSION 3.20)
project(sha1_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(sha1_openssl OBJECT sha1_evp.cpp sha1_lowlevel.cpp sha1_mac_kdf.cpp not_sha1.cpp)
target_link_libraries(sha1_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# SHA1_Init/Update/Final/Transform and HMAC_CTX are OSSL_DEPRECATEDIN_3_0.
target_compile_options(sha1_openssl PRIVATE -Wno-deprecated-declarations)
