// Lithium (matt-42/lithium master @ 33da2beb). This file includes no Lithium header directly; it gets
// li::http_api through users_api.hpp.
//
// Expected endpoints, relative to the api object they are registered on:
//   make_users_api(), mounted by main.cpp at /api/v1/users (v1 at /api/v1, then /users):
//     GET    /list          -> UserController::list    (std::bind of a member-function pointer)
//     GET    /{{id}}        -> UserController::get     (lambda that forwards to a member function)
//     POST   /create        -> UserController::create  (lambda; path written without a leading slash)
//     DELETE /remove/{{id}} -> UserController::remove  (lambda that forwards to a member function)
//   register_admin_routes(api), called by main.cpp on root_api:
//     GET    /admin/stats   -> lambda (inline)
//     POST   /admin/reindex -> lambda (inline)
// Full paths: GET /api/v1/users/list, GET /api/v1/users/{{id}}, POST /api/v1/users/create,
//             DELETE /api/v1/users/remove/{{id}},
//             GET /admin/stats, POST /admin/reindex.

#include <functional>

#include "symbols.hh"
#include "users_api.hpp"

using namespace li;

void UserController::list(http_request& request, http_response& response) {
  response.write_json(s::users = std::vector<std::string>{"a", "b"});
}

void UserController::get(http_request& request, http_response& response) {
  auto params = request.url_parameters(s::id = int());
  response.write_json(s::id = params.id);
}

void UserController::create(http_request& request, http_response& response) {
  auto params = request.post_parameters(s::name = std::string());
  response.write_json(s::name = params.name);
}

void UserController::remove(http_request& request, http_response& response) {
  auto params = request.url_parameters(s::id = int());
  response.write_json(s::removed = params.id);
}

http_api make_users_api(UserController& controller) {
  http_api api;

  api.get("/list") = std::bind(&UserController::list, &controller, std::placeholders::_1,
                               std::placeholders::_2);

  api.get("/{{id}}") = [&controller](http_request& request, http_response& response) {
    controller.get(request, response);
  };

  api.post("create") = [&controller](http_request& request, http_response& response) {
    controller.create(request, response);
  };

  api.delete_("/remove/{{id}}") = [&controller](http_request& request, http_response& response) {
    controller.remove(request, response);
  };

  return api;
}

void register_admin_routes(http_api& api) {
  api.get("/admin/stats") = [](http_request& request, http_response& response) {
    response.write_json(s::uptime = 1234);
  };

  api.post("/admin/reindex") = [](http_request& request, http_response& response) {
    response.write("reindex queued");
  };
}
