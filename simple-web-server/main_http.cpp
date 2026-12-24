// Simple-Web-Server v3.1.1 (gitlab.com/eidheim/Simple-Web-Server, master as of 2025-09) - plain HTTP server.
// The route table is two nested std::maps: server.resource[<path regex string>][<method string>] = <handler>.
// Routes are assignment expressions whose left side is a double subscript, NOT function calls.
// Paths are ECMAScript regexes matched with regex_match against request->path (the path without the query string).
//
// Expected endpoints:
//   GET     ^/$                                  -> lambda (inline, index)
//   GET     ^/info$                              -> lambda (inline)
//   POST    ^/string$                            -> lambda (inline)
//   POST    ^/json$                              -> handle_json (free function, passed by name)
//   GET     ^/match/([0-9]+)$                    -> lambda; path parameter = regex capture group 1 (request->path_match[1])
//   GET     ^/files/(.+)$                        -> &handle_file (free function, address-of)
//   GET     ^/health/?$                          -> HealthController::check (member function via std::bind)
//   GET     ^/api/v1/status$                     -> HealthController::status (member function via lambda capturing `this`-like object)
//   GET     ^/api/v1/items$                      -> list_items (handler stored in a named std::function variable)
//   POST    ^/api/v1/items$                      -> create_items_handler (handler built by a factory function call)
//   GET     ^/products/?$                        -> lambda (route via alias reference: auto &products = server.resource[...])
//   POST    ^/products/?$                        -> lambda (same alias)
//   PUT     ^/products/([0-9]+)$                 -> lambda (alias reference of the inner map)
//   DELETE  ^/products/([0-9]+)$                 -> lambda (same alias)
//   PATCH   ^/products/([0-9]+)$                 -> lambda (same alias)
//   OPTIONS ^/products/([0-9]+)$                 -> lambda (same alias)
//   HEAD    ^/ping$                              -> lambda
//   PROPFIND ^/dav/.*$                           -> lambda (any method string is accepted, no validation)
//   GET     ^/admin/(users|groups)/([a-z0-9_-]+)$ -> lambda (regex alternation + two captures)
//   GET     ^/legacy/report\.csv$                -> lambda (route key is a raw string literal R"(...)")
//   GET     (default_resource, no path)          -> serve_static (STATIC FILE fallback: called when no resource regex matches)
//   POST    (default_resource, no path)          -> lambda (fallback for unmatched POSTs)
//   + routes registered in user_routes.cpp via register_user_routes(server, users) (see that file)
//
// Not endpoints (callbacks with a similar assignment shape):
//   server.on_error = ...       (error callback)
//   server.config.port = 8080   (configuration)

#include "server_http.hpp"     // vendored copy; installed form is <simple-web-server/server_http.hpp>
#include "status_code.hpp"
#include "user_routes.hpp"

#include <boost/filesystem.hpp>
#include <fstream>
#include <functional>
#include <memory>
#include <sstream>
#include <string>

using namespace std;
using namespace std::placeholders;

using HttpServer = SimpleWeb::Server<SimpleWeb::HTTP>;
using Handler = function<void(shared_ptr<HttpServer::Response>, shared_ptr<HttpServer::Request>)>;

static void handle_json(shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
  response->write(SimpleWeb::StatusCode::success_ok, request->content.string());
}

static void handle_file(shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
  response->write("file: " + request->path_match[1].str());
}

static void serve_static(shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
  try {
    auto web_root_path = boost::filesystem::canonical("web");
    auto path = boost::filesystem::canonical(web_root_path / request->path);
    if(boost::filesystem::is_directory(path)) {
      path /= "index.html";
    }
    auto ifs = make_shared<ifstream>(path.string(), ifstream::in | ios::binary);
    response->write(*ifs);
  }
  catch(const exception &e) {
    response->write(SimpleWeb::StatusCode::client_error_bad_request, e.what());
  }
}

static Handler make_create_items_handler(const string &table) {
  return [table](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    response->write(SimpleWeb::StatusCode::success_created, table + ": " + request->content.string());
  };
}

class HealthController {
public:
  void check(shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write("ok");
  }
  void status(shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write("{\"status\":\"up\"}");
  }
};

int main() {
  HttpServer server;
  server.config.port = 8080;
  server.config.thread_pool_size = 4;

  // 1. Canonical form: object.resource[<regex string literal>][<method string literal>] = <lambda>;
  server.resource["^/$"]["GET"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write("index");
  };

  server.resource["^/info$"]["GET"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    stringstream stream;
    stream << request->method << " " << request->path << " HTTP/" << request->http_version;
    response->write(stream);
  };

  server.resource["^/string$"]["POST"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    auto content = request->content.string();
    *response << "HTTP/1.1 200 OK\r\nContent-Length: " << content.length() << "\r\n\r\n"
              << content;
  };

  // 2. Free function by name, and by address.
  server.resource["^/json$"]["POST"] = handle_json;
  server.resource["^/files/(.+)$"]["GET"] = &handle_file;

  // 3. Path parameters are regex capture groups, read positionally from request->path_match.
  server.resource["^/match/([0-9]+)$"]["GET"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    response->write(request->path_match[1].str());
  };

  // 4. Member functions: std::bind, or a lambda that forwards to the object.
  HealthController health;
  server.resource["^/health/?$"]["GET"] = bind(&HealthController::check, &health, _1, _2);

  // 5. "Prefix"/versioning is only string concatenation in the key expression; there is no group/mount API.
  const string api_prefix = "/api/v1";
  server.resource["^" + api_prefix + "/status$"]["GET"] = [&health](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    health.status(response, request);
  };

  Handler list_items = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write("[]");
  };
  server.resource["^" + api_prefix + "/items$"]["GET"] = list_items;
  server.resource["^" + api_prefix + "/items$"]["POST"] = make_create_items_handler("items");

  // 6. Alias references: the path and the method end up in different statements.
  auto &products = server.resource["^/products/?$"];
  products["GET"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write("[]");
  };
  products["POST"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    response->write(SimpleWeb::StatusCode::success_created, request->content.string());
  };

  auto &product = server.resource["^/products/([0-9]+)$"];
  for(const auto *method : {"PUT", "DELETE", "PATCH", "OPTIONS"}) {
    product[method] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
      response->write(request->method + " product " + request->path_match[1].str());
    };
  }

  // 7. Any method token works; there is no default method and no "any method" wildcard.
  server.resource["^/ping$"]["HEAD"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write();
  };
  server.resource["^/dav/.*$"]["PROPFIND"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write(SimpleWeb::StatusCode::success_multi_status);
  };

  // 8. Richer regexes and raw string literal keys.
  server.resource["^/admin/(users|groups)/([a-z0-9_-]+)$"]["GET"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> request) {
    response->write(request->path_match[1].str() + "/" + request->path_match[2].str());
  };
  server.resource[R"(^/legacy/report\.csv$)"]["GET"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write("a,b\n1,2\n");
  };

  // 9. Cross-file registration helper taking the server by reference (see user_routes.cpp).
  UserService users;
  register_user_routes(server, users);

  // 10. STATIC FILES / fallback: default_resource has only a method key, no path.
  server.default_resource["GET"] = serve_static;
  server.default_resource["POST"] = [](shared_ptr<HttpServer::Response> response, shared_ptr<HttpServer::Request> /*request*/) {
    response->write(SimpleWeb::StatusCode::client_error_not_found);
  };

  // Not a route.
  server.on_error = [](shared_ptr<HttpServer::Request> /*request*/, const SimpleWeb::error_code & /*ec*/) {};

  server.start();
}
