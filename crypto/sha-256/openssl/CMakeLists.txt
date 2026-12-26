cmake_minimum_required(VERSION 3.20)
project(sha256_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(sha256_openssl OBJECT sha256_evp.cpp sha256_lowlevel.cpp sha256_mac_kdf.cpp not_sha256.cpp)
target_link_libraries(sha256_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# SHA256_Init/Update/Final/Transform, HMAC_CTX and RSA_sign are OSSL_DEPRECATEDIN_3_0.
target_compile_options(sha256_openssl PRIVATE -Wno-deprecated-declarations)
# sha256_boringssl.cpp needs BoringSSL (or AWS-LC) headers instead of OpenSSL; build it in a BoringSSL tree:
#   add_library(sha256_boringssl OBJECT sha256_boringssl.cpp)
#   target_link_libraries(sha256_boringssl PRIVATE crypto)
