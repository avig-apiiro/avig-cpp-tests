cmake_minimum_required(VERSION 3.20)
project(sha1_standalone CXX)
set(CMAKE_CXX_STANDARD 20)
# Vendored snippets: only declarations are shipped here, so these are compile-only object libraries.
add_library(sha1_reid OBJECT reid/use_sha1.cpp)
add_library(sha1_vog OBJECT vog/use_sha1.cpp)
find_package(Boost 1.75 REQUIRED)
add_library(sha1_boost OBJECT boost-uuid/use_sha1.cpp boost-beast/use_sha1.cpp not_sha1.cpp)
target_link_libraries(sha1_boost PRIVATE Boost::headers)
