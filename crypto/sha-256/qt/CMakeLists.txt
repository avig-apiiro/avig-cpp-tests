cmake_minimum_required(VERSION 3.20)
project(sha256_qt CXX)
set(CMAKE_CXX_STANDARD 20)
# sha256_into_buffer uses QCryptographicHash::hashInto (Qt 6.8+); QCryptographicHash::algorithm() and
# supportsAlgorithm() (not_sha256.cpp) need Qt 6.5+.
find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network)
add_library(sha256_qt OBJECT sha256_qt.cpp not_sha256.cpp)
target_link_libraries(sha256_qt PRIVATE Qt6::Core Qt6::Network)
