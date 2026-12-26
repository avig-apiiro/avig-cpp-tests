cmake_minimum_required(VERSION 3.20)
project(chacha20_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(chacha20_openssl OBJECT chacha20_evp.cpp not_chacha20.cpp)
target_link_libraries(chacha20_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# chacha20_libressl_lowlevel.cpp needs LibreSSL headers; chacha20_boringssl_lowlevel.cpp and
# not_chacha20_boringssl.cpp need BoringSSL headers. Build them against those trees separately.
