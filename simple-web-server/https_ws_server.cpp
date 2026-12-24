// Simple-Web-Server v3.1.1 (HTTPS) + Simple-WebSocket-Server v2.0.2 (gitlab.com/eidheim/Simple-WebSocket-Server).
//
// Expected endpoints:
//   HTTPS server (port 8443), SimpleWeb::Server<SimpleWeb::HTTPS>:
//     GET  ^/secure/info$       -> lambda
//     POST ^/secure/echo$       -> lambda
//     GET  ^/version$           -> lambda in register_meta_routes<SimpleWeb::HTTPS> (user_routes.hpp)
//     GET  (default_resource)   -> lambda (fallback, 404 text)
//     on_upgrade                -> lambda: hands every request carrying an "Upgrade" header to ws_bridge (WEBSOCKET bridge;
//                                  the path is decided by ws_bridge.endpoint regexes below, not by on_upgrade)
//   WEBSOCKET endpoints reached through the HTTPS server's on_upgrade (SocketServer<WS> ws_bridge, never start()ed):
//     WS   ^/chat/?$            -> on_open / on_message / on_close lambdas
//   Standalone WS server (port 8080), SimpleWeb::SocketServer<SimpleWeb::WS>:
//     WS   ^/echo/?$            -> echo.on_message lambda (+ on_open, on_close, on_handshake, on_error)
//     WS   ^/echo_all/?$        -> lambda (endpoint assigned directly, no alias)
//     WS   ^/rooms/([a-z]+)/?$  -> RoomHandler::on_message (member function via lambda); room = connection->path_match[1]
//   Standalone WSS server (port 8444), SimpleWeb::SocketServer<SimpleWeb::WSS>:
//     WSS  ^/secure-echo/?$     -> lambda

#include "server_https.hpp"   // brings in server_http.hpp; defines SimpleWeb::HTTPS
#include "server_ws.hpp"      // Simple-WebSocket-Server; installed form is <simple-websocket-server/server_ws.hpp>
#include "server_wss.hpp"
#include "user_routes.hpp"

#include <memory>
#include <string>
#include <thread>

using namespace std;

using HttpsServer = SimpleWeb::Server<SimpleWeb::HTTPS>;
using WsServer = SimpleWeb::SocketServer<SimpleWeb::WS>;
using WssServer = SimpleWeb::SocketServer<SimpleWeb::WSS>;

class RoomHandler {
public:
  void on_message(shared_ptr<WsServer::Connection> connection, shared_ptr<WsServer::InMessage> in_message) {
    connection->send(connection->path_match[1].str() + ": " + in_message->string());
  }
};

int main() {
  // ---------------- HTTPS server: same resource/default_resource maps as Server<HTTP> ----------------
  HttpsServer https_server("server.crt", "server.key");
  https_server.config.port = 8443;

  https_server.resource["^/secure/info$"]["GET"] = [](shared_ptr<HttpsServer::Response> response, shared_ptr<HttpsServer::Request> request) {
    response->write(request->remote_endpoint().address().to_string());
  };
  https_server.resource["^/secure/echo$"]["POST"] = [](shared_ptr<HttpsServer::Response> response, shared_ptr<HttpsServer::Request> request) {
    response->write(request->content.string());
  };
  register_meta_routes(https_server);

  https_server.default_resource["GET"] = [](shared_ptr<HttpsServer::Response> response, shared_ptr<HttpsServer::Request> /*request*/) {
    response->write(SimpleWeb::StatusCode::client_error_not_found, "not found");
  };

  // ---------------- WEBSOCKET via on_upgrade: HTTP(S) server hands the socket to a SocketServer ----------------
  // on_upgrade is a single std::function on the HTTP server (no path, no method). It fires for ANY request with an
  // "Upgrade" header, before resource lookup. The socket type of the bridge must equal the HTTP server's socket type
  // (HTTPS <-> WSS, HTTP <-> WS). The plain-HTTP variant is shown in the comment at the end of main().
  WssServer ws_bridge("server.crt", "server.key");
  auto &chat = ws_bridge.endpoint["^/chat/?$"];
  chat.on_open = [](shared_ptr<WssServer::Connection> connection) {
    connection->send("welcome");
  };
  chat.on_message = [](shared_ptr<WssServer::Connection> connection, shared_ptr<WssServer::InMessage> in_message) {
    connection->send(in_message->string());
  };
  chat.on_close = [](shared_ptr<WssServer::Connection> /*connection*/, int /*status*/, const string & /*reason*/) {};

  https_server.on_upgrade = [&ws_bridge](unique_ptr<SimpleWeb::HTTPS> &socket, shared_ptr<HttpsServer::Request> request) {
    auto connection = make_shared<WssServer::Connection>(std::move(socket));
    connection->method = std::move(request->method);
    connection->path = std::move(request->path);
    connection->query_string = std::move(request->query_string);
    connection->http_version = std::move(request->http_version);
    connection->header = std::move(request->header);
    ws_bridge.upgrade(connection);
  };

  // ---------------- Standalone WEBSOCKET server: endpoint[<regex>] then per-event callbacks ----------------
  WsServer ws_server;
  ws_server.config.port = 8080;

  // Canonical upstream form: alias reference, then assign callbacks on the alias.
  auto &echo = ws_server.endpoint["^/echo/?$"];
  echo.on_message = [](shared_ptr<WsServer::Connection> connection, shared_ptr<WsServer::InMessage> in_message) {
    connection->send(in_message->string());
  };
  echo.on_open = [](shared_ptr<WsServer::Connection> /*connection*/) {};
  echo.on_close = [](shared_ptr<WsServer::Connection> /*connection*/, int /*status*/, const string & /*reason*/) {};
  echo.on_handshake = [](shared_ptr<WsServer::Connection> /*connection*/, SimpleWeb::CaseInsensitiveMultimap & /*response_header*/) {
    return SimpleWeb::StatusCode::information_switching_protocols;
  };
  echo.on_error = [](shared_ptr<WsServer::Connection> /*connection*/, const SimpleWeb::error_code & /*ec*/) {};

  // Direct form without alias: object.endpoint[<regex>].on_message = handler;
  ws_server.endpoint["^/echo_all/?$"].on_message = [&ws_server](shared_ptr<WsServer::Connection> /*connection*/, shared_ptr<WsServer::InMessage> in_message) {
    auto out_message = in_message->string();
    for(auto &a_connection : ws_server.get_connections()) {
      a_connection->send(out_message);
    }
  };

  // Member function handler, path parameter from regex capture.
  RoomHandler rooms;
  ws_server.endpoint["^/rooms/([a-z]+)/?$"].on_message = [&rooms](shared_ptr<WsServer::Connection> connection, shared_ptr<WsServer::InMessage> in_message) {
    rooms.on_message(connection, in_message);
  };

  // ---------------- Standalone WSS server ----------------
  WssServer wss_server("server.crt", "server.key");
  wss_server.config.port = 8444;
  wss_server.endpoint["^/secure-echo/?$"].on_message = [](shared_ptr<WssServer::Connection> connection, shared_ptr<WssServer::InMessage> in_message) {
    connection->send(in_message->string());
  };

  // Plain-HTTP equivalent of the bridge (socket types WS == HTTP == asio::ip::tcp::socket):
  //   SimpleWeb::Server<SimpleWeb::HTTP> http_server;
  //   WsServer ws_for_http;
  //   ws_for_http.endpoint["^/live/?$"].on_message = ...;
  //   http_server.on_upgrade = [&ws_for_http](unique_ptr<SimpleWeb::HTTP> &socket, shared_ptr<SimpleWeb::Server<SimpleWeb::HTTP>::Request> request) {
  //     auto connection = make_shared<WsServer::Connection>(std::move(socket));
  //     connection->path = std::move(request->path);
  //     connection->header = std::move(request->header);
  //     ws_for_http.upgrade(connection);
  //   };

  thread ws_thread([&ws_server]() { ws_server.start(); });
  thread wss_thread([&wss_server]() { wss_server.start(); });
  https_server.start();
  ws_thread.join();
  wss_thread.join();
}
