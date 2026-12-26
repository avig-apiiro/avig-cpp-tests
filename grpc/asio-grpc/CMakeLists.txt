cmake_minimum_required(VERSION 3.20)
project(asio_grpc_endpoint_samples CXX)

set(CMAKE_CXX_STANDARD 20)

find_package(gRPC CONFIG REQUIRED)
find_package(Boost REQUIRED COMPONENTS coroutine)
find_package(asio-grpc CONFIG REQUIRED)

# protos/orders.proto imports google/api/annotations.proto: point GOOGLEAPIS_DIR at a googleapis checkout.
set(GOOGLEAPIS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/googleapis" CACHE PATH "googleapis checkout")

add_library(orders_proto protos/orders.proto ${GOOGLEAPIS_DIR}/google/api/annotations.proto
                         ${GOOGLEAPIS_DIR}/google/api/http.proto)
target_link_libraries(orders_proto PUBLIC gRPC::grpc++)
target_include_directories(orders_proto PUBLIC ${CMAKE_CURRENT_BINARY_DIR})
set(PROTO_IMPORT_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/protos ${GOOGLEAPIS_DIR})
protobuf_generate(TARGET orders_proto LANGUAGE cpp IMPORT_DIRS ${PROTO_IMPORT_DIRS})
protobuf_generate(TARGET orders_proto LANGUAGE grpc GENERATE_EXTENSIONS .grpc.pb.h .grpc.pb.cc
    PLUGIN "protoc-gen-grpc=\$<TARGET_FILE:gRPC::grpc_cpp_plugin>" IMPORT_DIRS ${PROTO_IMPORT_DIRS})

add_executable(awaitable_server awaitable_server.cpp other_handlers.cpp)
target_link_libraries(awaitable_server PRIVATE orders_proto asio-grpc::asio-grpc Boost::coroutine)

add_executable(generic_server generic_server.cpp)
target_link_libraries(generic_server PRIVATE asio-grpc::asio-grpc Boost::coroutine)

# legacy_v2_repeatedly_request.cpp targets asio-grpc v2.x and does not build against v3.
