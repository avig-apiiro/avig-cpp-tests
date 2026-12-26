cmake_minimum_required(VERSION 3.20)
project(blowfish_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(blowfish_openssl OBJECT blowfish_evp.cpp blowfish_lowlevel.cpp not_blowfish.cpp)
target_link_libraries(blowfish_openssl PRIVATE OpenSSL::Crypto)
# blowfish_boringssl.cpp needs BoringSSL headers (openssl/cipher.h) and libdecrepit: build it separately against BoringSSL.
