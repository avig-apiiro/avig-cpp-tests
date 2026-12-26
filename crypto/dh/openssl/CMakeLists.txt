cmake_minimum_required(VERSION 3.20)
project(dh_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(dh_openssl OBJECT dh_evp_paramgen.cpp dh_evp_named_group.cpp dh_evp_derive.cpp dh_lowlevel_deprecated.cpp not_dh.cpp)
target_link_libraries(dh_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# dh_boringssl.cpp needs BoringSSL headers instead of OpenSSL: build it separately against BoringSSL.
