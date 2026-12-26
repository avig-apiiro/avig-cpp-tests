cmake_minimum_required(VERSION 3.20)
project(sha1_qt CXX)
set(CMAKE_CXX_STANDARD 20)
# sha1_into_buffer (QCryptographicHash::hashInto) needs Qt 6.8+ and is #if-guarded; the rest also builds with Qt 5.15.
find_package(Qt6 REQUIRED COMPONENTS Core Network)
add_library(sha1_qt OBJECT sha1_qt.cpp not_sha1.cpp)
target_link_libraries(sha1_qt PRIVATE Qt6::Core Qt6::Network)
