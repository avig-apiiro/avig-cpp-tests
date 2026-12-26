cmake_minimum_required(VERSION 3.20)
project(rc4_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(rc4_openssl OBJECT rc4_evp.cpp rc4_lowlevel.cpp rc4_pbe.cpp not_rc4.cpp)
target_link_libraries(rc4_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# RC4_* low-level functions are OSSL_DEPRECATEDIN_3_0.
target_compile_options(rc4_openssl PRIVATE -Wno-deprecated-declarations)
# rc4_boringssl.cpp needs BoringSSL headers (openssl/cipher.h, openssl/nid.h); build it against that tree separately.
