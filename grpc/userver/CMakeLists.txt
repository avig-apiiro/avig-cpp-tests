cmake_minimum_required(VERSION 3.14)
project(userver-grpc-endpoint-samples CXX)

find_package(userver COMPONENTS grpc REQUIRED)

userver_add_grpc_library(${PROJECT_NAME}-proto PROTOS weather/weather.proto)

add_executable(${PROJECT_NAME} main.cpp src/weather_service.cpp)
target_include_directories(${PROJECT_NAME} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(${PROJECT_NAME} PRIVATE userver::grpc ${PROJECT_NAME}-proto)
