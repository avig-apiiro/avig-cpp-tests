// nghttp2-asio (libnghttp2_asio), nghttp2/nghttp2-asio main @ 2022-08-11.
// Routes are registered by helper functions that receive the server by reference. The prefix is a runtime string
// ("/api/v1", passed from main.cpp), concatenated by user code - the library has no groups/prefix/mount concept.
// Path "parameters" do not exist in the library: the subtree pattern "/api/v1/users/" catches everything below it and the
// handler slices req.uri().path itself.
//
// Expected endpoints (prefix = "/api/v1", resolved from main.cpp):
//   GET    /api/v1/users          -> UsersApi::on_collection -> list_users      (std::bind member pointer; method from req.method()=="GET")
//   POST   /api/v1/users          -> UsersApi::on_collection -> create_user     (method from req.method()=="POST")
//   GET    /api/v1/users/{id}     -> UsersApi::on_user                         (subtree "/api/v1/users/"; lambda capturing this; id sliced by hand)
//   DELETE /api/v1/users/{id}     -> UsersApi::on_user                         (switch-like if chain on req.method())
//   ANY    /api/v1/version        -> lambda in register_ops_routes             (no method check)
//   GET    /api/v1/metrics        -> MetricsHandler::operator()                (function object; method looked up in a map)
//   ANY    /api/v1/debug/         -> lambda in register_ops_routes             (subtree)

#include "users_api.hpp"

#include <functional>

namespace app {

using namespace nghttp2::asio_http2;
using namespace nghttp2::asio_http2::server;

UsersApi::UsersApi(std::string prefix) : prefix_(std::move(prefix)) {}

void UsersApi::register_routes(http2 &server) {
  server.handle(prefix_ + "/users",
                std::bind(&UsersApi::on_collection, this, std::placeholders::_1, std::placeholders::_2));

  server.handle(prefix_ + "/users/", [this](const request &req, const response &res) {
    on_user(req, res);
  });
}

void UsersApi::on_collection(const request &req, const response &res) {
  const auto &method = req.method();
  if (method == "GET") {
    list_users(res);
  } else if (method == "POST") {
    create_user(req, res);
  } else {
    res.write_head(405);
    res.end();
  }
}

void UsersApi::on_user(const request &req, const response &res) {
  const auto &path = req.uri().path;
  auto id = path.substr(prefix_.size() + std::string("/users/").size());
  if (id.empty() || id.find('/') != std::string::npos) {
    res.write_head(404);
    res.end();
    return;
  }
  if (req.method() == "GET") {
    auto it = users_.find(id);
    if (it == users_.end()) {
      res.write_head(404);
      res.end();
      return;
    }
    res.write_head(200, {{"content-type", {"application/json"}}});
    res.end(it->second);
    return;
  }
  if (req.method() == "DELETE") {
    users_.erase(id);
    res.write_head(204);
    res.end();
    return;
  }
  res.write_head(405);
  res.end();
}

void UsersApi::list_users(const response &res) {
  std::string body = "[";
  for (const auto &kv : users_) {
    if (body.size() > 1) {
      body += ",";
    }
    body += kv.second;
  }
  body += "]";
  res.write_head(200, {{"content-type", {"application/json"}}});
  res.end(body);
}

void UsersApi::create_user(const request &req, const response &res) {
  auto body = std::make_shared<std::string>();
  req.on_data([this, body, &res](const uint8_t *data, std::size_t len) {
    if (len == 0) {
      users_[std::to_string(users_.size() + 1)] = *body;
      res.write_head(201);
      res.end(*body);
      return;
    }
    body->append(reinterpret_cast<const char *>(data), len);
  });
}

struct MetricsHandler {
  std::map<std::string, std::function<void(const response &)>> by_method{
      {"GET", [](const response &res) {
         res.write_head(200, {{"content-type", {"text/plain"}}});
         res.end("requests_total 42\n");
       }}};

  void operator()(const request &req, const response &res) const {
    auto it = by_method.find(req.method());
    if (it == by_method.end()) {
      res.write_head(405);
      res.end();
      return;
    }
    it->second(res);
  }
};

void register_ops_routes(http2 &server, const std::string &prefix) {
  server.handle(prefix + "/version", [](const request &req, const response &res) {
    res.write_head(200);
    res.end("1.0.0\n");
  });

  request_cb metrics = MetricsHandler{};
  server.handle(prefix + "/metrics", metrics);

  server.handle(prefix + "/debug/", [](const request &req, const response &res) {
    res.write_head(200);
    res.end(req.uri().path + "\n");
  });
}

} // namespace app
