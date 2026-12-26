cmake_minimum_required(VERSION 3.20)
project(md5_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(md5_openssl OBJECT md5_evp.cpp md5_lowlevel.cpp md5_mac_kdf.cpp not_md5.cpp)
target_link_libraries(md5_openssl PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# MD5_* low-level functions and HMAC_CTX are OSSL_DEPRECATEDIN_3_0.
target_compile_options(md5_openssl PRIVATE -Wno-deprecated-declarations)
