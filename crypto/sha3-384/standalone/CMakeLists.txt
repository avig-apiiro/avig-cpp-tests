cmake_minimum_required(VERSION 3.20)
project(sha3_384_standalone CXX)
set(CMAKE_CXX_STANDARD 20)
# Headers in each directory are declaration-only copies of the upstream public API (no implementation files), so these
# targets only compile; linking needs the upstream .c/.cpp files.
foreach(impl sha3iuf tiny_sha3 xkcp stbrumme)
  file(GLOB srcs ${impl}/*.cpp)
  add_library(sha3_384_${impl} OBJECT ${srcs})
  target_include_directories(sha3_384_${impl} PRIVATE ${impl})
endforeach()
# Bitcoin Core (crypto/sha3.h: SHA3_256 only) and ethash (keccak256/keccak512 only) have no 384-bit variant.
