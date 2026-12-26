cmake_minimum_required(VERSION 3.20)
project(desede_openssl CXX)
set(CMAKE_CXX_STANDARD 20)
find_package(OpenSSL 3.0 REQUIRED)
add_library(desede_openssl OBJECT
    desede_evp_getters.cpp
    desede_evp_names.cpp
    desede_lowlevel_deprecated.cpp
    not_desede.cpp)
target_link_libraries(desede_openssl PRIVATE OpenSSL::Crypto OpenSSL::SSL)
# The low-level DES_* API is deprecated in OpenSSL 3.0.
set_source_files_properties(desede_lowlevel_deprecated.cpp not_desede.cpp PROPERTIES COMPILE_OPTIONS -Wno-deprecated-declarations)
