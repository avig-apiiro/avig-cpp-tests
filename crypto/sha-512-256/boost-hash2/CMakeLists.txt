cmake_minimum_required(VERSION 3.20)
project(sha512_256_boost_hash2 CXX)
set(CMAKE_CXX_STANDARD 20)
# Boost.Hash2 is header-only and ships with Boost 1.88+.
find_package(Boost 1.88 REQUIRED)
add_library(sha512_256_boost_hash2 OBJECT sha512_256_boost_hash2.cpp not_sha512_256.cpp)
target_link_libraries(sha512_256_boost_hash2 PRIVATE Boost::headers)
