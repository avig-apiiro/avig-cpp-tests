cmake_minimum_required(VERSION 3.20)
project(blowfish_commoncrypto CXX)
set(CMAKE_CXX_STANDARD 20)
# CommonCrypto is part of libSystem on Apple platforms; no find_package needed.
add_library(blowfish_commoncrypto OBJECT blowfish_commoncrypto.cpp not_blowfish.cpp)
