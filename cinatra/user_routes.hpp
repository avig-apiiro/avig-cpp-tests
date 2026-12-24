// Cinatra 1.0.0 - cross-file registration: a controller class plus a helper that takes the server by
// reference and a prefix parameter. The final paths depend on the caller (main.cpp passes "/api/v1").
// Cinatra has no controller base class, no route macros and no router groups: this is plain user code.
//
// Expected endpoints (with prefix = "/api/v1" as passed from main.cpp; "{prefix}" if unresolved):
//   GET     {prefix}/users             -> app::user_controller::list_users
//   POST    {prefix}/users             -> app::user_controller::create_user   (aspect auth_t)
//   GET     {prefix}/users/:id         -> app::user_controller::get_or_update_user
//   PUT     {prefix}/users/:id         -> app::user_controller::get_or_update_user
//   DELETE  {prefix}/users/:id         -> app::user_controller::delete_user
//   GET     {prefix}/users/:id/avatar  -> lambda

#pragma once

#include <string>
#include <string_view>

#include "cinatra/coro_http_server.hpp"

namespace app {

struct auth_t {
  bool before(cinatra::coro_http_request &req,
              cinatra::coro_http_response &resp) {
    if (req.get_header_value("Authorization").empty()) {
      resp.set_status_and_content(cinatra::status_type::unauthorized, "");
      return false;
    }
    return true;
  }
};

class user_controller {
 public:
  void list_users(cinatra::coro_http_request &, cinatra::coro_http_response &resp) {
    resp.set_status_and_content(cinatra::status_type::ok, "[]");
  }

  async_simple::coro::Lazy<void> create_user(cinatra::coro_http_request &req,
                                             cinatra::coro_http_response &resp) {
    resp.set_status_and_content(cinatra::status_type::created,
                                std::string(req.get_body()));
    co_return;
  }

  void get_or_update_user(cinatra::coro_http_request &req,
                          cinatra::coro_http_response &resp) {
    resp.set_status_and_content(cinatra::status_type::ok, req.params_["id"]);
  }

  void delete_user(cinatra::coro_http_request &, cinatra::coro_http_response &resp) {
    resp.set_status(cinatra::status_type::no_content);
  }
};

inline void register_user_routes(cinatra::coro_http_server &server,
                                 user_controller &ctrl, std::string_view prefix) {
  std::string base = std::string(prefix) + "/users";

  server.set_http_handler<cinatra::GET>(base, &user_controller::list_users, ctrl);
  server.set_http_handler<cinatra::POST>(base, &user_controller::create_user,
                                         ctrl, auth_t{});
  server.set_http_handler<cinatra::GET, cinatra::PUT>(
      base + "/:id", &user_controller::get_or_update_user, ctrl);
  server.set_http_handler<cinatra::DEL>(base + "/:id",
                                        &user_controller::delete_user, ctrl);
  server.set_http_handler<cinatra::GET>(
      base + "/:id/avatar",
      [](cinatra::coro_http_request &req, cinatra::coro_http_response &resp) {
        resp.set_status_and_content(cinatra::status_type::ok, req.params_["id"]);
      });
}

}  // namespace app
