// yalantinglibs 0.6.1 (alibaba/yalantinglibs) - Cinatra shipped as "coro_http".
// <ylt/coro_http/coro_http_server.hpp> includes <cinatra/coro_http_server.hpp> (from
// include/ylt/standalone/) and declares `namespace coro_http = cinatra;`. Same API as standalone Cinatra.
// Note: in ylt 0.6.1 set_static_res_dir walks the directory at startup and registers one exact GET route
// per file found on disk (master Cinatra registers a single regex route instead).
//
// Expected endpoints:
//   server (port 8080):
//     GET  /metrics            -> metrics_service::render (member fn pointer, owner *this)
//     GET  /api/items          -> lambda
//     POST /api/items          -> lambda (coroutine)
//     GET  /api/items/:id      -> lambda (radix path param)
//     GET  /chat               -> lambda   [WEBSOCKET]
//     GET  /<each file in ./public>  -> built-in file handler  [STATIC] set_static_res_dir("", "public")
//   admin (port 8081):
//     POST /admin/reload       -> reload (free function)
//     GET  /admin/(\w+)        -> lambda (raw regex)

#include <string>

#include "ylt/coro_http/coro_http_client.hpp"
#include "ylt/coro_http/coro_http_server.hpp"

using namespace coro_http;

class metrics_service {
 public:
  explicit metrics_service(coro_http_server &server) {
    server.set_http_handler<GET>("/metrics", &metrics_service::render, *this);
  }

 private:
  void render(coro_http_request &, coro_http_response &resp) {
    resp.set_status_and_content(status_type::ok, "# HELP up 1");
  }
};

void reload(coro_http_request &, coro_http_response &resp) {
  resp.set_status_and_content(status_type::ok, "reloaded");
}

int main() {
  coro_http_server server(4, 8080);
  metrics_service metrics(server);

  server.set_http_handler<coro_http::GET>(
      "/api/items", [](coro_http_request &, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, "[]");
      });

  server.set_http_handler<coro_http::http_method::POST>(
      "/api/items",
      [](coro_http_request &req,
         coro_http_response &resp) -> async_simple::coro::Lazy<void> {
        resp.set_status_and_content(status_type::created,
                                    std::string(req.get_body()));
        co_return;
      });

  server.set_http_handler<GET>(
      "/api/items/:id", [](coro_http_request &req, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, req.params_["id"]);
      });

  // [WEBSOCKET]
  server.set_http_handler<GET>(
      "/chat",
      [](coro_http_request &req,
         coro_http_response &) -> async_simple::coro::Lazy<void> {
        while (true) {
          auto result = co_await req.get_conn()->read_websocket();
          if (result.ec || result.type == ws_frame_type::WS_CLOSE_FRAME) {
            break;
          }
          co_await req.get_conn()->write_websocket(result.data);
        }
      });

  // [STATIC] uri prefix "" -> files served at their path relative to ./public
  server.set_static_res_dir("", "public");

  coro_http_server admin(1, 8081);
  admin.set_http_handler<POST>("/admin/reload", reload);
  admin.set_http_handler<GET>(
      R"(/admin/(\w+))", [](coro_http_request &req, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, req.matches_.str(1));
      });
  admin.async_start();

  // Client-side calls below are NOT routes (false-positive bait).
  coro_http_client client{};
  auto r = client.get("http://127.0.0.1:8081/admin/status");
  (void)r;

  server.sync_start();
  return 0;
}
