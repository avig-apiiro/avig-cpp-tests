cmake_minimum_required(VERSION 3.20)
project(mlkem_liboqs CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(liboqs REQUIRED)
add_library(mlkem_liboqs OBJECT mlkem_liboqs_c.cpp not_mlkem.cpp mlkem_liboqs_cpp.cpp)
target_link_libraries(mlkem_liboqs PRIVATE OQS::oqs)
# mlkem_liboqs_cpp.cpp also needs liboqs-cpp's include/ dir (header-only): add it with target_include_directories.
