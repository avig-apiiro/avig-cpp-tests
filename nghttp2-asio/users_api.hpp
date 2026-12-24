// nghttp2-asio (libnghttp2_asio), nghttp2/nghttp2-asio main @ 2022-08-11.
// Declares a "controller" class. This header has no routes itself; registration happens in users_api.cpp.
// Note: users_api.cpp does NOT include <nghttp2/asio_http2_server.h> directly - it only gets it through this header,
// so a per-file include gate on the .cpp alone would miss its routes.
//
// Expected endpoints: none in this file (see users_api.cpp).

#pragma once

#include <map>
#include <string>

#include <nghttp2/asio_http2_server.h>

namespace app {

namespace h2 = nghttp2::asio_http2::server;

class UsersApi {
public:
  explicit UsersApi(std::string prefix);

  void register_routes(h2::http2 &server);

private:
  void on_collection(const h2::request &req, const h2::response &res);
  void on_user(const h2::request &req, const h2::response &res);
  void list_users(const h2::response &res);
  void create_user(const h2::request &req, const h2::response &res);

  std::string prefix_;
  std::map<std::string, std::string> users_;
};

void register_ops_routes(h2::http2 &server, const std::string &prefix);

} // namespace app
