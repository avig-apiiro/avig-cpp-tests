cmake_minimum_required(VERSION 3.20)
project(mlkem_wolfssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(PkgConfig REQUIRED)
pkg_check_modules(WOLFSSL REQUIRED IMPORTED_TARGET wolfssl>=5.9)
add_library(mlkem_wolfssl OBJECT mlkem_wolfcrypt.cpp not_mlkem.cpp)
target_link_libraries(mlkem_wolfssl PRIVATE PkgConfig::WOLFSSL)
# wolfSSL must be configured with --enable-mlkem (and --enable-mldsa for not_mlkem.cpp).
# mlkem_wolfcrypt_kyber_legacy.cpp needs wolfSSL 5.7.x headers (wolfssl/wolfcrypt/kyber.h): build separately.
