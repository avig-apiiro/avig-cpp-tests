cmake_minimum_required(VERSION 3.20)
project(mlkem_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.5 REQUIRED)
add_library(mlkem_openssl OBJECT mlkem_evp_keygen.cpp mlkem_evp_encap_decap.cpp not_mlkem.cpp)
target_link_libraries(mlkem_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# mlkem_awslc.cpp needs AWS-LC headers (same include paths, different API): build it separately against AWS-LC.
