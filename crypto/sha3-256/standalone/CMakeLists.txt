cmake_minimum_required(VERSION 3.20)
project(sha3_256_standalone CXX)
set(CMAKE_CXX_STANDARD 20)
# Headers in each directory are declaration-only copies of the upstream public API (no implementation files), so these
# targets only compile; linking needs the upstream .c/.cpp files.
foreach(impl sha3iuf tiny_sha3 xkcp stbrumme)
  file(GLOB srcs ${impl}/*.cpp)
  add_library(sha3_256_${impl} OBJECT ${srcs})
  target_include_directories(sha3_256_${impl} PRIVATE ${impl})
endforeach()
add_library(sha3_256_bitcoin OBJECT bitcoin/use_sha3_256.cpp)
target_include_directories(sha3_256_bitcoin PRIVATE bitcoin)
add_library(sha3_256_ethash OBJECT ethash/not_sha3_256.cpp)
target_include_directories(sha3_256_ethash PRIVATE ethash)
