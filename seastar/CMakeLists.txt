# Seastar httpd example build. seastar_generate_swagger() runs scripts/seastar-json2code.py --create-cc
# and writes ${OUT_DIR}/<file>.json.hh + <file>.json.cc (namespace seastar::httpd::<stem>_json).
# The generated files are build outputs: they are NOT in the source tree a static analyzer sees.
cmake_minimum_required (VERSION 3.13)
project (inventory_httpd CXX)
find_package (Seastar REQUIRED)

seastar_generate_swagger (
  TARGET items_swagger
  VAR items_swagger_files
  IN_FILE ${CMAKE_CURRENT_SOURCE_DIR}/api-doc/items.json
  OUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/api-doc)

seastar_generate_swagger (
  TARGET metrics_swagger
  VAR metrics_swagger_files
  IN_FILE ${CMAKE_CURRENT_SOURCE_DIR}/api-doc/metrics.json
  OUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/api-doc)

add_executable (inventory_httpd
  ${items_swagger_files}
  ${metrics_swagger_files}
  main.cc
  manual_routes.cc
  generated_routes.cc)
target_include_directories (inventory_httpd PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries (inventory_httpd PRIVATE Seastar::seastar)
add_dependencies (inventory_httpd items_swagger metrics_swagger)
