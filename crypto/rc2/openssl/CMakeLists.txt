cmake_minimum_required(VERSION 3.20)
project(rc2_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(rc2_openssl OBJECT rc2_evp.cpp rc2_lowlevel.cpp not_rc2.cpp)
target_link_libraries(rc2_openssl PRIVATE OpenSSL::Crypto)
# RC2_* low-level functions are OSSL_DEPRECATEDIN_3_0; RC2 itself lives in the legacy provider at runtime.
target_compile_options(rc2_openssl PRIVATE -Wno-deprecated-declarations)
# rc2_boringssl.cpp needs BoringSSL headers (openssl/cipher.h, openssl/nid.h); build it against that tree separately.
