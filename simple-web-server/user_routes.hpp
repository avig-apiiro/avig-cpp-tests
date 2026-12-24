// Simple-Web-Server v3.1.1 - declarations for the cross-file registration helpers in user_routes.cpp.
// This header defines no endpoints itself, except the template helper at the bottom.
//
// Expected endpoints (from the inline template, registered on whatever server type it is called with):
//   GET  ^/version$ -> lambda (inside template register_meta_routes<socket_type>, server type is a template parameter)

#pragma once

#include <simple-web-server/server_http.hpp>   // installed header path (CMake install DESTINATION include/simple-web-server)

#include <memory>
#include <string>

using HttpServer = SimpleWeb::Server<SimpleWeb::HTTP>;

class UserService {
public:
  std::string list() const;
  std::string get(const std::string &id) const;
  void remove(const std::string &id);

  void handle_create(std::shared_ptr<HttpServer::Response> response, std::shared_ptr<HttpServer::Request> request);
};

void register_user_routes(HttpServer &server, UserService &users);

// Helper templated on the socket type, so it works for both Server<HTTP> and Server<HTTPS>.
template <class socket_type>
void register_meta_routes(SimpleWeb::Server<socket_type> &server) {
  using Server = SimpleWeb::Server<socket_type>;
  server.resource["^/version$"]["GET"] = [](std::shared_ptr<typename Server::Response> response, std::shared_ptr<typename Server::Request> /*request*/) {
    response->write("3.1.1");
  };
}
