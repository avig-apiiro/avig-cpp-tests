// cpp-httplib v0.72.0 — class-held server, member-function handlers, string-concatenated prefixes,
// a route table loop, and a registration helper called from main.cpp.
//
// Expected endpoints (METHOD path -> handler). Every Get() also answers HEAD.
// ApiServer is built with api_prefix "/api/v1" in run_api_server() below:
//   GET    /api/v1/items                 -> ApiServer::handle_list_items     (lambda capturing this)
//   GET    /api/v1/items/:id             -> ApiServer::handle_get_item       (std::bind + placeholders)
//   POST   /api/v1/items                 -> ApiServer::handle_create_item    (generic lambda, auto params)
//   DELETE /api/v1/items/:id             -> ApiServer::handle_delete_item    (std::bind, using-declared placeholders)
//   POST   /api/v1/items/upload          -> ApiServer::handle_stream_upload  (ContentReader overload via lambda)
//   WEBSOCKET (GET upgrade) /api/v1/notifications -> ApiServer::handle_notifications [WEBSOCKET route]
//   GET    /status                       -> ApiServer::handle_status          (static member function pointer)
//   GET    /about                        -> lambda in route table k_routes    (registered in a loop)
//   GET    /time                         -> lambda in route table k_routes    (registered in a loop)
//   GET    /metrics  (second server, port 9100) -> lambda via metrics_server_->Get
//   STATIC GET/HEAD /api/v1/static -> ./static                 [STATIC mount]
// From register_admin_routes(svr, "/admin") called in main.cpp (prefix comes from the caller):
//   GET    /admin/stats                  -> lambda
//   POST   /admin/reload                 -> lambda
//   DELETE /admin/users/:id              -> lambda

#include "api_server.h"

#include <functional>
#include <thread>
#include <vector>

void register_admin_routes(httplib::Server &svr, const std::string &prefix) {
  svr.Get(prefix + "/stats", [](const httplib::Request &, httplib::Response &res) {
    res.set_content(R"({"requests":0})", "application/json");
  });

  svr.Post(prefix + "/reload", [](const httplib::Request &, httplib::Response &res) {
    res.status = httplib::StatusCode::Accepted_202;
  });

  const std::string users_base = prefix + "/users";
  svr.Delete(users_base + "/:id", [](const httplib::Request &req, httplib::Response &res) {
    res.set_content("deleted " + req.path_params.at("id"), "text/plain");
  });
}

namespace {

struct RouteDef {
  const char *path;
  httplib::Server::Handler handler;
};

const std::vector<RouteDef> k_routes = {
    {"/about", [](const httplib::Request &, httplib::Response &res) { res.set_content("about", "text/plain"); }},
    {"/time", [](const httplib::Request &, httplib::Response &res) { res.set_content("now", "text/plain"); }},
};

}  // namespace

ApiServer::ApiServer(std::string api_prefix)
    : api_prefix_(std::move(api_prefix)), metrics_server_(std::make_unique<httplib::Server>()) {}

void ApiServer::setup_routes() {
  using std::placeholders::_1;
  using std::placeholders::_2;

  const std::string items = api_prefix_ + "/items";

  server_.Get(items, [this](const httplib::Request &req, httplib::Response &res) {
    handle_list_items(req, res);
  });

  server_.Get(items + "/:id", std::bind(&ApiServer::handle_get_item, this, std::placeholders::_1,
                                        std::placeholders::_2));

  server_.Post(items, [this](const auto &req, auto &res) { handle_create_item(req, res); });

  server_.Delete(items + "/:id", std::bind(&ApiServer::handle_delete_item, this, _1, _2));

  server_.Post(items + "/upload",
               [this](const httplib::Request &req, httplib::Response &res,
                      const httplib::ContentReader &reader) { handle_stream_upload(req, res, reader); });

  server_.WebSocket(api_prefix_ + "/notifications",
                    [this](const httplib::Request &req, httplib::ws::WebSocket &ws) {
                      handle_notifications(req, ws);
                    });

  server_.Get("/status", &ApiServer::handle_status);

  for (const auto &route : k_routes) {
    server_.Get(route.path, route.handler);
  }

  server_.set_mount_point(api_prefix_ + "/static", "./static");

  metrics_server_->Get("/metrics", [](const httplib::Request &, httplib::Response &res) {
    res.set_content("# TYPE up gauge\nup 1\n", "text/plain; version=0.0.4");
  });
}

bool ApiServer::start(const std::string &host, int port) {
  std::thread metrics([this] { metrics_server_->listen("0.0.0.0", 9100); });
  metrics.detach();
  return server_.listen(host, port);
}

void ApiServer::handle_list_items(const httplib::Request &, httplib::Response &res) {
  res.set_content("[]", "application/json");
}

void ApiServer::handle_get_item(const httplib::Request &req, httplib::Response &res) {
  res.set_content(R"({"id":")" + req.path_params.at("id") + R"("})", "application/json");
}

void ApiServer::handle_create_item(const httplib::Request &req, httplib::Response &res) {
  res.status = httplib::StatusCode::Created_201;
  res.set_content(req.body, "application/json");
}

void ApiServer::handle_delete_item(const httplib::Request &, httplib::Response &res) {
  res.status = httplib::StatusCode::NoContent_204;
}

void ApiServer::handle_stream_upload(const httplib::Request &, httplib::Response &res,
                                     const httplib::ContentReader &reader) {
  size_t total = 0;
  reader([&](const char *, size_t n) {
    total += n;
    return true;
  });
  res.set_content(std::to_string(total), "text/plain");
}

void ApiServer::handle_notifications(const httplib::Request &, httplib::ws::WebSocket &ws) {
  ws.send("subscribed");
  std::string msg;
  while (ws.read(msg)) {
  }
}

void ApiServer::handle_status(const httplib::Request &, httplib::Response &res) {
  res.set_content("up", "text/plain");
}

int run_api_server(int port) {
  ApiServer api("/api/v1");
  api.setup_routes();
  return api.start("0.0.0.0", port) ? 0 : 1;
}
