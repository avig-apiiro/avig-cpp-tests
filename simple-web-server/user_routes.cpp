// Simple-Web-Server v3.1.1 - routes registered in a helper that receives the server by reference.
// Nothing in this file names SimpleWeb::Server directly except via the HttpServer alias from user_routes.hpp;
// the receiver is a function parameter (`server`) or a parameter-derived reference (`routes`, `users_by_id`).
//
// Expected endpoints:
//   GET    ^/users/?$                 -> lambda calling UserService::list
//   POST   ^/users/?$                 -> UserService::handle_create (member function via lambda forwarding)
//   GET    ^/users/([0-9a-f]{24})$    -> lambda calling UserService::get; path param = capture 1 (24-hex id)
//   DELETE ^/users/([0-9a-f]{24})$    -> lambda calling UserService::remove
//   GET    ^/version$                 -> lambda in register_meta_routes<SimpleWeb::HTTP> (user_routes.hpp)

#include "user_routes.hpp"

#include <map>

using namespace std;

string UserService::list() const {
  return "[]";
}

string UserService::get(const string &id) const {
  return "{\"id\":\"" + id + "\"}";
}

void UserService::remove(const string & /*id*/) {}

void UserService::handle_create(shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
  response->write(SimpleWeb::StatusCode::success_created, request->content.string());
}

void register_user_routes(HttpServer &server, UserService &users) {
  // The whole route table can itself be aliased; the receiver of the subscript is then not `server`.
  auto &routes = server.resource;

  routes["^/users/?$"]["GET"] = [&users](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write(users.list());
  };
  routes["^/users/?$"]["POST"] = [&users](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    users.handle_create(response, request);
  };

  const string id_pattern = "([0-9a-f]{24})";
  auto &users_by_id = server.resource["^/users/" + id_pattern + "$"];
  users_by_id["GET"] = [&users](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    response->write(users.get(request->path_match[1].str()));
  };
  users_by_id["DELETE"] = [&users](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    users.remove(request->path_match[1].str());
    response->write(SimpleWeb::StatusCode::success_no_content);
  };

  register_meta_routes(server);
}
