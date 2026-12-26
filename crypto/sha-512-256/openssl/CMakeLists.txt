cmake_minimum_required(VERSION 3.20)
project(sha512_256_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(sha512_256_openssl OBJECT sha512_256_evp.cpp sha512_256_mac_kdf.cpp not_sha512_256.cpp)
target_link_libraries(sha512_256_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# HMAC_CTX / HMAC_Init_ex / EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF) are deprecated or discouraged in 3.x.
target_compile_options(sha512_256_openssl PRIVATE -Wno-deprecated-declarations)
# sha512_256_boringssl.cpp needs BoringSSL (or AWS-LC) headers instead of OpenSSL; build it in a BoringSSL tree:
#   add_library(sha512_256_boringssl OBJECT sha512_256_boringssl.cpp)
#   target_link_libraries(sha512_256_boringssl PRIVATE crypto)
