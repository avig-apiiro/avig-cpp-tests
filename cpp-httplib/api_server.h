// cpp-httplib v0.72.0 — class-based wrapper around httplib::Server (the library itself has no controller concept).
//
// Expected endpoints: none declared in this header (it only declares the handler member functions that
// api_server.cpp binds to routes). See api_server.cpp for the endpoint list.

#pragma once

#include <httplib.h>

#include <memory>
#include <string>

void register_admin_routes(httplib::Server &svr, const std::string &prefix);

class ApiServer {
public:
  explicit ApiServer(std::string api_prefix);

  void setup_routes();
  bool start(const std::string &host, int port);

private:
  void handle_list_items(const httplib::Request &req, httplib::Response &res);
  void handle_get_item(const httplib::Request &req, httplib::Response &res);
  void handle_create_item(const httplib::Request &req, httplib::Response &res);
  void handle_delete_item(const httplib::Request &req, httplib::Response &res);
  void handle_stream_upload(const httplib::Request &req, httplib::Response &res,
                            const httplib::ContentReader &reader);
  void handle_notifications(const httplib::Request &req, httplib::ws::WebSocket &ws);

  static void handle_status(const httplib::Request &req, httplib::Response &res);

  std::string api_prefix_;
  httplib::Server server_;
  std::unique_ptr<httplib::Server> metrics_server_;
};
