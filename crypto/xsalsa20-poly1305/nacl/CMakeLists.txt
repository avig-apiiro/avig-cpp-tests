cmake_minimum_required(VERSION 3.20)
project(xsalsa20poly1305_nacl CXX)
set(CMAKE_CXX_STANDARD 20)
# TweetNaCl ships as tweetnacl.c + tweetnacl.h vendored into the project; point TWEETNACL_DIR at them.
set(TWEETNACL_DIR "" CACHE PATH "Directory holding tweetnacl.h")
add_library(xsalsa20poly1305_tweetnacl OBJECT secretbox_box_tweetnacl.cpp not_xsalsa20poly1305.cpp)
target_include_directories(xsalsa20poly1305_tweetnacl PRIVATE ${TWEETNACL_DIR})
# Original NaCl: headers from its build tree (build/<host>/include/<abi>) or Debian libnacl-dev (/usr/include/nacl).
set(NACL_INCLUDE_DIR "/usr/include/nacl" CACHE PATH "Directory holding NaCl crypto_box.h")
add_library(xsalsa20poly1305_nacl_cpp OBJECT secretbox_box_nacl_cpp.cpp)
target_include_directories(xsalsa20poly1305_nacl_cpp PRIVATE ${NACL_INCLUDE_DIR})
