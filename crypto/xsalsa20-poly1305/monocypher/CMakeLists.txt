cmake_minimum_required(VERSION 3.20)
project(xsalsa20poly1305_monocypher CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
# not_xsalsa20poly1305.cpp targets Monocypher 4.x; not_xsalsa20poly1305_v3.cpp targets 3.x (crypto_lock API).
pkg_check_modules(MONOCYPHER REQUIRED IMPORTED_TARGET monocypher)
add_library(xsalsa20poly1305_monocypher OBJECT not_xsalsa20poly1305.cpp)
target_link_libraries(xsalsa20poly1305_monocypher PRIVATE PkgConfig::MONOCYPHER)
