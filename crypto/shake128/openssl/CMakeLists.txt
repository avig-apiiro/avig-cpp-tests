cmake_minimum_required(VERSION 3.20)
project(shake128_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(shake128_openssl OBJECT shake128_evp.cpp not_shake128.cpp)
target_link_libraries(shake128_openssl PRIVATE OpenSSL::Crypto)
# shake128_boringssl_awslc.cpp needs BoringSSL or AWS-LC headers instead of OpenSSL; build it in such a tree:
#   add_library(shake128_boringssl OBJECT shake128_boringssl_awslc.cpp)
#   target_link_libraries(shake128_boringssl PRIVATE crypto)
