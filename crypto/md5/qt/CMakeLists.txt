cmake_minimum_required(VERSION 3.20)
project(md5_qt CXX)
set(CMAKE_CXX_STANDARD 20)
# md5_into_buffer uses QCryptographicHash::hashInto (Qt 6.8+).
find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network)
add_library(md5_qt OBJECT md5_qt.cpp not_md5.cpp)
target_link_libraries(md5_qt PRIVATE Qt6::Core Qt6::Network)
