cmake_minimum_required(VERSION 3.20)
project(rc2_commoncrypto CXX)
set(CMAKE_CXX_STANDARD 20)
# CommonCrypto is part of libSystem on Apple platforms; no find_package needed.
add_library(rc2_commoncrypto OBJECT rc2_commoncrypto.cpp not_rc2.cpp)
