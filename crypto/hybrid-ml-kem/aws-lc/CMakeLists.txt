cmake_minimum_required(VERSION 3.20)
project(hybrid_ml_kem_awslc CXX)
set(CMAKE_CXX_STANDARD 20)
# AWS-LC installs aws-lc-config.cmake with targets AWS::crypto and AWS::ssl.
find_package(aws-lc REQUIRED)
add_library(hybrid_ml_kem_awslc OBJECT hybrid_tls_groups_awslc.cpp not_hybrid_ml_kem.cpp)
target_link_libraries(hybrid_ml_kem_awslc PRIVATE AWS::crypto AWS::ssl)
# s2n_policy.cpp needs s2n-tls (find_package(s2n) -> AWS::s2n).
find_package(s2n QUIET)
if (s2n_FOUND)
    add_library(hybrid_ml_kem_s2n OBJECT s2n_policy.cpp)
    target_link_libraries(hybrid_ml_kem_s2n PRIVATE AWS::s2n)
endif ()
