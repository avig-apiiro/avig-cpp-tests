// nghttp2-asio (libnghttp2_asio), nghttp2/nghttp2-asio main @ 2022-08-11.
// Wires the server: owns the http2 object, picks the API prefix, calls the registration helpers in users_api.cpp,
// and starts a cleartext (h2c) listener asynchronously.
//
// Expected endpoints registered from this file:
//   ANY  /ping                  -> lambda (exact; registered via a fully qualified type name)
//   (the /api/v1/... endpoints are registered in users_api.cpp, with prefix "/api/v1" passed from here)

#include <iostream>
#include <string>

#include <nghttp2/asio_http2_server.h>

#include "users_api.hpp"

int main() {
  boost::system::error_code ec;

  const std::string api_prefix = "/api/v1";

  nghttp2::asio_http2::server::http2 server;
  server.num_threads(2);
  server.read_timeout(boost::posix_time::seconds(30));

  app::UsersApi users(api_prefix);
  users.register_routes(server);
  app::register_ops_routes(server, api_prefix);

  if (!server.handle("/ping", [](const nghttp2::asio_http2::server::request &req,
                                 const nghttp2::asio_http2::server::response &res) {
        res.write_head(200);
        res.end("pong\n");
      })) {
    std::cerr << "duplicate pattern" << std::endl;
  }

  if (server.listen_and_serve(ec, "0.0.0.0", "8080", true)) {
    std::cerr << "error: " << ec.message() << std::endl;
    return 1;
  }
  server.join();
  return 0;
}
