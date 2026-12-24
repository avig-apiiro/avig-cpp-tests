// Cross-file registration helper declared here, defined in api_routes.cpp, called from server_main.cpp:
//   register_api_routes(http, "/api/v2");
// No routes are registered in this header.
#pragma once

#include <string>

struct evhttp;

void register_api_routes(struct evhttp *http, const std::string &prefix);
