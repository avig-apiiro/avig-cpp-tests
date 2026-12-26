cmake_minimum_required(VERSION 3.20)
project(blake3_cryptopp_modern CXX)
set(CMAKE_CXX_STANDARD 20)
# cryptopp-modern installs a CMake package "cryptopp-modern" (target cryptopp::cryptopp) and pkg-config libcryptopp /
# cryptopp-modern. Upstream Crypto++ has no BLAKE3, so these samples do not build against it.
find_package(cryptopp-modern REQUIRED CONFIG)
add_library(blake3_cryptopp_modern OBJECT blake3_cryptopp_modern.cpp not_blake3.cpp)
target_link_libraries(blake3_cryptopp_modern PRIVATE cryptopp::cryptopp)
