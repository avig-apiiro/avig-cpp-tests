cmake_minimum_required(VERSION 3.20)
project(shake128_standalone CXX)
set(CMAKE_CXX_STANDARD 20)
# Headers in each directory are declaration-only copies of the upstream public API (no implementation files), so these
# targets only compile; linking needs the upstream .c files.
foreach(impl xkcp tiny_sha3)
  file(GLOB srcs ${impl}/*.cpp)
  add_library(shake128_${impl} OBJECT ${srcs})
  target_include_directories(shake128_${impl} PRIVATE ${impl})
endforeach()
