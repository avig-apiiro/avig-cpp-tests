// Lithium (matt-42/lithium master @ 33da2beb). Declarations only; no routes are registered in this header.
// Expected endpoints: none here. users_api.cpp defines the functions below; main.cpp mounts them.

#pragma once

#include <lithium_http_server.hh>

struct UserController {
  void list(li::http_request& request, li::http_response& response);
  void get(li::http_request& request, li::http_response& response);
  void create(li::http_request& request, li::http_response& response);
  void remove(li::http_request& request, li::http_response& response);
};

li::http_api make_users_api(UserController& controller);

void register_admin_routes(li::http_api& api);
