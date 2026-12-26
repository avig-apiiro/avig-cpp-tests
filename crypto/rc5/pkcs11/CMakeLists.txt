cmake_minimum_required(VERSION 3.20)
project(rc5_pkcs11 CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(NSS REQUIRED IMPORTED_TARGET nss)
# rc5_cryptoki.cpp only needs a pkcs11.h; NSS's include dir provides one.
add_library(rc5_pkcs11 OBJECT rc5_nss.cpp rc5_cryptoki.cpp not_rc5.cpp)
target_link_libraries(rc5_pkcs11 PRIVATE PkgConfig::NSS)
