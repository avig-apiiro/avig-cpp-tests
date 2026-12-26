cmake_minimum_required(VERSION 3.20)
project(sha3_256_qt CXX)
set(CMAKE_CXX_STANDARD 20)
# sha3_256_into_buffer uses QCryptographicHash::hashInto (Qt 6.8+); QCryptographicHash::algorithm() and
# supportsAlgorithm() (not_sha3_256.cpp) need Qt 6.5+.
find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network)
add_library(sha3_256_qt OBJECT sha3_256_qt.cpp not_sha3_256.cpp)
target_link_libraries(sha3_256_qt PRIVATE Qt6::Core Qt6::Network)
# not_sha3_256_keccak_compat.cpp #defines QT_SHA3_KECCAK_COMPAT itself; the same effect from the build would be
#   target_compile_definitions(<target> PRIVATE QT_SHA3_KECCAK_COMPAT)
add_library(sha3_256_qt_keccak_compat OBJECT not_sha3_256_keccak_compat.cpp)
target_link_libraries(sha3_256_qt_keccak_compat PRIVATE Qt6::Core)
