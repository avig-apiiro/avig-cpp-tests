cmake_minimum_required(VERSION 3.20)
project(blake3_traps CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(blake3_traps_openssl OBJECT not_blake3_blake2_openssl.cpp)
target_link_libraries(blake3_traps_openssl PRIVATE OpenSSL::Crypto)
# sph_blake.h / sph_types.h are copies of the sphlib headers (as vendored by cpuminer-multi); compile-only.
add_library(blake3_traps_sphlib OBJECT not_blake3_original_blake.cpp)
target_include_directories(blake3_traps_sphlib PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
