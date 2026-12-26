cmake_minimum_required(VERSION 3.20)
project(grpcpp_endpoint_samples CXX)

set(CMAKE_CXX_STANDARD 17)

find_package(Protobuf CONFIG REQUIRED)
find_package(gRPC CONFIG REQUIRED)

# protos/inventory.proto imports google/api/annotations.proto: point GOOGLEAPIS_DIR at a googleapis checkout.
set(GOOGLEAPIS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/googleapis" CACHE PATH "googleapis checkout")

add_library(protos
    protos/helloworld.proto
    protos/inventory.proto
    protos/ping.proto
    ${GOOGLEAPIS_DIR}/google/api/annotations.proto
    ${GOOGLEAPIS_DIR}/google/api/http.proto)
target_link_libraries(protos PUBLIC protobuf::libprotobuf gRPC::grpc++)
target_include_directories(protos PUBLIC ${CMAKE_CURRENT_BINARY_DIR})

set(PROTO_IMPORT_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/protos ${GOOGLEAPIS_DIR})
protobuf_generate(TARGET protos LANGUAGE cpp IMPORT_DIRS ${PROTO_IMPORT_DIRS})
protobuf_generate(TARGET protos LANGUAGE grpc GENERATE_EXTENSIONS .grpc.pb.h .grpc.pb.cc
    PLUGIN "protoc-gen-grpc=\$<TARGET_FILE:gRPC::grpc_cpp_plugin>" IMPORT_DIRS ${PROTO_IMPORT_DIRS})

foreach(sample sync_server callback_server async_server mixed_server generic_server client_not_endpoints)
    add_executable(${sample} ${sample}.cc)
    target_link_libraries(${sample} PRIVATE protos)
endforeach()
target_link_libraries(sync_server PRIVATE gRPC::grpc++_reflection)

add_executable(inventory_server inventory_service.cc)
target_link_libraries(inventory_server PRIVATE protos)
