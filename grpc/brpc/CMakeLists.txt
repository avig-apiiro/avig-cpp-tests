cmake_minimum_required(VERSION 3.16)
project(brpc_grpc_endpoint_samples CXX)

set(CMAKE_CXX_STANDARD 17)

find_package(Protobuf REQUIRED)
find_library(BRPC_LIB brpc REQUIRED)
find_library(GFLAGS_LIB gflags REQUIRED)

# Plain protoc --cpp_out: cc_generic_services in echo.proto generates the service base classes; no gRPC plugin.
protobuf_generate_cpp(PROTO_SRCS PROTO_HDRS echo.proto)

add_executable(echo_server server.cpp ${PROTO_SRCS})
target_include_directories(echo_server PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(echo_server PRIVATE ${BRPC_LIB} ${GFLAGS_LIB} protobuf::libprotobuf)
