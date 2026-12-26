cmake_minimum_required(VERSION 3.20)
project(rc5_botan CXX)
# Botan 1.10 is the last series with RC5 (removed in 1.11.32); its headers are C++98/11 era.
set(CMAKE_CXX_STANDARD 17)
find_package(PkgConfig REQUIRED)
pkg_check_modules(BOTAN110 REQUIRED IMPORTED_TARGET botan-1.10)
add_library(rc5_botan OBJECT rc5_botan110_legacy.cpp not_rc5.cpp)
target_link_libraries(rc5_botan PRIVATE PkgConfig::BOTAN110)
