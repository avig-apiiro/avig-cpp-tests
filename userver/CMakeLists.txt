# userver v3.3 -- build wiring relevant to routing (chaotic-openapi handler codegen + config merge).
cmake_minimum_required(VERSION 3.14)
project(myservice CXX)

find_package(userver COMPONENTS core chaotic chaotic-openapi easy REQUIRED)

add_executable(${PROJECT_NAME} src/main.cpp src/handlers.cpp src/chaotic_view.cpp)
target_link_libraries(${PROJECT_NAME} userver::core)

# HANDLER codegen: generates handlers/greeter/<op>/handler.{hpp,cpp}, chaotic_handlers_list.hpp and
# config.chaotic.yaml (path/method per operation); writes view stubs into SRC_DIR on first run.
userver_target_generate_openapi_handlers(
    ${PROJECT_NAME}-handler-greeter_objs
    NAME greeter
    OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/handlers/greeter"
    SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src"
    SCHEMAS "${CMAKE_CURRENT_SOURCE_DIR}/api/greeter.yaml"
)
target_link_libraries(${PROJECT_NAME} ${PROJECT_NAME}-handler-greeter_objs)

# CLIENT codegen (NOT endpoints of this service -- do not confuse with the handler spec above):
# userver_target_generate_openapi_client(${PROJECT_NAME}-client-users_objs NAME users SCHEMAS clients/users.yaml)

# Merges every config.chaotic.yaml in the link graph with the hand-written config (hand-written wins).
userver_generate_config_yaml(
    ${PROJECT_NAME}
    BASE_CONFIGS "${CMAKE_CURRENT_SOURCE_DIR}/configs/static_config.yaml"
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/config.yaml"
)

# easy-library prototype: routes are in C++, config generated in memory.
add_executable(${PROJECT_NAME}-easy src/easy_main.cpp)
target_link_libraries(${PROJECT_NAME}-easy userver::easy)
