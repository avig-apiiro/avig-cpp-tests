cmake_minimum_required(VERSION 3.20)
project(sha3_512_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(sha3_512_openssl OBJECT sha3_512_evp.cpp sha3_512_mac_kdf.cpp not_sha3_512.cpp)
target_link_libraries(sha3_512_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# HMAC_CTX / HMAC_Init_ex are OSSL_DEPRECATEDIN_3_0.
target_compile_options(sha3_512_openssl PRIVATE -Wno-deprecated-declarations)
# sha3_512_boringssl_awslc.cpp needs BoringSSL or AWS-LC headers instead of OpenSSL; build it in such a tree:
#   add_library(sha3_512_boringssl OBJECT sha3_512_boringssl_awslc.cpp)
#   target_link_libraries(sha3_512_boringssl PRIVATE crypto)
