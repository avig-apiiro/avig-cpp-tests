cmake_minimum_required(VERSION 3.20)
project(cast_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(cast_openssl OBJECT cast_evp.cpp cast_lowlevel.cpp not_cast.cpp)
target_link_libraries(cast_openssl PRIVATE OpenSSL::Crypto)
# cast_boringssl.cpp needs BoringSSL headers (openssl/cipher.h, bssl::UniquePtr) and libdecrepit: build it separately against BoringSSL.
