cmake_minimum_required(VERSION 3.20)
project(rc5_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
# RC5 is disabled in default OpenSSL builds: the RC5 samples compile to nothing unless OpenSSL was configured with enable-rc5.
add_library(rc5_openssl OBJECT rc5_evp.cpp rc5_lowlevel.cpp not_rc5.cpp)
target_link_libraries(rc5_openssl PRIVATE OpenSSL::Crypto)
