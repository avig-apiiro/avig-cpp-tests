cmake_minimum_required(VERSION 3.20)
project(sha384_qt CXX)
set(CMAKE_CXX_STANDARD 20)
# sha384_into_buffer uses QCryptographicHash::hashInto (Qt 6.8+); Blake2b_384 needs Qt 6.0+.
find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network)
add_library(sha384_qt OBJECT sha384_qt.cpp not_sha384.cpp)
target_link_libraries(sha384_qt PRIVATE Qt6::Core Qt6::Network)
