// Cinatra 1.0.0 (qicosmos/cinatra master, Dec 2026) - standalone, header-only, C++20 coroutines.
// Server type: cinatra::coro_http_server. Handler signature: (coro_http_request&, coro_http_response&),
// returning void or async_simple::coro::Lazy<void>.
//
// Expected endpoints:
//   GET     /                                    -> lambda (sync)
//   GET     /coro                                -> lambda (coroutine, returns Lazy<void>)
//   GET     /hello                               -> lambda (multi-method registration, see next line)
//   POST    /hello                               -> same lambda
//   POST    /upload                              -> lambda (multipart)
//   PUT     /echo                                -> make_echo_handler() (factory-returned lambda)
//   POST    /echo                                -> make_echo_handler() (same registration)
//   GET     /health                              -> health (free function)
//   GET     /version                             -> &version_handler (free function, address-of)
//   DELETE  /cache                               -> clear_cache_handler (std::function variable)
//   PATCH   /settings                            -> lambda (http_method::PATCH, no short constant exists)
//   OPTIONS /settings                            -> lambda
//   HEAD    /ping                                -> lambda
//   GET     /person                              -> person_t::foo (member fn pointer + owner object)
//   GET     /person/coro                         -> person_t::foo_coro (member fn pointer, coroutine)
//   GET     /aspect                              -> lambda, aspects check_t + log_t
//   POST    /aspect                              -> same lambda, aspects check_t + log_t
//   GET     /aspect/data                         -> person_t::with_data (member + owner + aspect get_data_t)
//   GET     /users/:userid/subscriptions/:subid  -> lambda (radix-tree path params, req.params_)
//   POST    /users/:userid/subscriptions/:subid  -> same lambda
//   GET     /files/:bucket/*path                 -> lambda (radix tree: ':' param + '*' catch-all)
//   GET     /numbers/(\d+)/test/(\d+)            -> lambda (raw std::regex, req.matches_)
//   GET     /test/{}/{}                          -> lambda ("{}" becomes ([^/]+) regex group)
//   GET     /api/v1/status                       -> lambda (path built by string concatenation)
//   GET     /ws                                  -> lambda   [WEBSOCKET] (plain GET route; handler reads frames)
//   GET     /assets/(.+)                         -> built-in file handler  [STATIC] set_static_res_dir("assets", "www")
//   GET     /proxy, POST /proxy                  -> built-in reverse-proxy handler (set_http_proxy_handler<GET, POST>)
//   GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|CONNECT|TRACE /backend -> built-in proxy (no methods given = all 9)
//   GET     /ws_proxy                            -> built-in websocket proxy  [WEBSOCKET] set_websocket_proxy_handler
//   (fallback, no path)                          -> set_default_handler lambda
//   GET     /api/v1/users                        -> app::user_controller::list_users      (registered in user_routes.hpp)
//   POST    /api/v1/users                        -> app::user_controller::create_user     (registered in user_routes.hpp)
//   GET     /api/v1/users/:id                    -> app::user_controller::get_or_update_user
//   PUT     /api/v1/users/:id                    -> app::user_controller::get_or_update_user
//   DELETE  /api/v1/users/:id                    -> app::user_controller::delete_user
//   GET     /api/v1/users/:id/avatar             -> lambda (inside register_user_routes)

#include <functional>
#include <iostream>
#include <string>
#include <thread>

#include "cinatra.hpp"  // pulls in cinatra/coro_http_server.hpp + coro_http_client.hpp
#include "user_routes.hpp"

using namespace cinatra;

struct log_t {
  bool before(coro_http_request &, coro_http_response &) {
    std::cout << "before log\n";
    return true;
  }

  bool after(coro_http_request &, coro_http_response &resp) {
    resp.add_header("x-logged", "1");
    return true;
  }
};

struct check_t {
  bool before(coro_http_request &req, coro_http_response &resp) {
    if (req.get_header_value("name").empty()) {
      resp.set_status_and_content(status_type::bad_request, "missing name");
      return false;
    }
    return true;
  }
};

struct get_data_t {
  bool before(coro_http_request &req, coro_http_response &) {
    req.set_aspect_data("hello world");
    return true;
  }
};

struct person_t {
  void foo(coro_http_request &, coro_http_response &resp) {
    resp.set_status_and_content(status_type::ok, "foo");
  }

  async_simple::coro::Lazy<void> foo_coro(coro_http_request &,
                                          coro_http_response &resp) {
    resp.set_status_and_content(status_type::ok, "foo coro");
    co_return;
  }

  void with_data(coro_http_request &req, coro_http_response &resp) {
    auto &val = req.get_aspect_data();
    resp.set_status_and_content(status_type::ok, std::string(val[0]));
  }
};

void health(coro_http_request &, coro_http_response &resp) {
  resp.set_status_and_content(status_type::ok, "healthy");
}

async_simple::coro::Lazy<void> version_handler(coro_http_request &,
                                               coro_http_response &resp) {
  resp.set_status_and_content(status_type::ok, "1.0.0");
  co_return;
}

auto make_echo_handler() {
  return [](coro_http_request &req, coro_http_response &resp) {
    resp.set_status_and_content(status_type::ok, std::string(req.get_body()));
  };
}

int main() {
  coro_http_server server(std::thread::hardware_concurrency(), 9001);

  server.set_http_handler<GET>(
      "/", [](coro_http_request &, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, "hello world");
      });

  server.set_http_handler<GET>(
      "/coro",
      [](coro_http_request &,
         coro_http_response &resp) -> async_simple::coro::Lazy<void> {
        co_await coro_io::post([&] {
          resp.set_status_and_content(status_type::ok, "from thread pool");
        });
      });

  server.set_http_handler<cinatra::GET, cinatra::POST>(
      "/hello", [](coro_http_request &, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, "hello");
      });

  server.set_http_handler<POST>(
      "/upload",
      [](coro_http_request &req,
         coro_http_response &resp) -> async_simple::coro::Lazy<void> {
        multipart_reader_t multipart(req.get_conn());
        auto boundary = req.get_boundary();
        while (true) {
          auto part_head = co_await multipart.read_part_head(boundary);
          if (part_head.ec) {
            co_return;
          }
          auto part_body = co_await multipart.read_part_body(boundary);
          if (part_body.ec || part_body.eof) {
            break;
          }
        }
        resp.set_status_and_content(status_type::ok, "multipart finished");
      });

  server.set_http_handler<PUT, POST>("/echo", make_echo_handler());

  server.set_http_handler<GET>("/health", health);
  server.set_http_handler<GET>("/version", &version_handler);

  std::function<void(coro_http_request &, coro_http_response &)>
      clear_cache_handler = [](coro_http_request &, coro_http_response &resp) {
        resp.set_status(status_type::no_content);
      };
  server.set_http_handler<DEL>("/cache", clear_cache_handler);

  server.set_http_handler<http_method::PATCH, http_method::OPTIONS>(
      "/settings", [](coro_http_request &req, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok,
                                    std::string(req.get_method()));
      });

  server.set_http_handler<cinatra::http_method::HEAD>(
      "/ping", [](coro_http_request &, coro_http_response &resp) {
        resp.set_status(status_type::ok);
      });

  person_t person{};
  server.set_http_handler<GET>("/person", &person_t::foo, person);
  server.set_http_handler<GET>("/person/coro", &person_t::foo_coro, person);

  server.set_http_handler<GET, POST>(
      "/aspect",
      [](coro_http_request &, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, "checked");
      },
      check_t{}, log_t{});

  server.set_http_handler<GET>("/aspect/data", &person_t::with_data, person,
                               get_data_t{});

  server.set_http_handler<GET, POST>(
      "/users/:userid/subscriptions/:subid",
      [](coro_http_request &req, coro_http_response &resp) {
        resp.set_status_and_content(
            status_type::ok, req.params_["userid"] + "/" + req.params_["subid"]);
      });

  server.set_http_handler<GET>(
      "/files/:bucket/*path",
      [](coro_http_request &req, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, req.params_["path"]);
      });

  server.set_http_handler<GET>(
      R"(/numbers/(\d+)/test/(\d+))",
      [](coro_http_request &req, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, req.matches_.str(1));
      });

  server.set_http_handler<GET>(
      "/test/{}/{}", [](coro_http_request &req, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, req.matches_.str(2));
      });

  const std::string api_prefix = "/api/v1";
  server.set_http_handler<GET>(
      api_prefix + "/status", [](coro_http_request &, coro_http_response &resp) {
        resp.set_status_and_content(status_type::ok, "up");
      });

  // [WEBSOCKET] There is no dedicated websocket API: the handshake is done by the connection for any
  // GET with "Upgrade: websocket"; the GET handler then loops over read_websocket()/write_websocket().
  server.set_http_handler<GET>(
      "/ws",
      [](coro_http_request &req,
         coro_http_response &) -> async_simple::coro::Lazy<void> {
        websocket_result result{};
        while (true) {
          result = co_await req.get_conn()->read_websocket();
          if (result.ec || result.type == ws_frame_type::WS_CLOSE_FRAME) {
            break;
          }
          auto ec = co_await req.get_conn()->write_websocket(result.data);
          if (ec) {
            break;
          }
        }
      });

  // [STATIC] Serves ./www (only the last path component is kept) under GET /assets/(.+).
  server.set_static_res_dir("assets", "www");

  server.set_http_proxy_handler<GET, POST>(
      "/proxy", {"127.0.0.1:9101", "127.0.0.1:9102"},
      coro_io::load_blance_algorithm::RR);
  server.set_http_proxy_handler("/backend", {"127.0.0.1:9103"},
                                coro_io::load_blance_algorithm::random);

  // [WEBSOCKET] Built-in websocket forwarder, registered as a GET route.
  server.set_websocket_proxy_handler("/ws_proxy", {"127.0.0.1:9104"});

  server.set_default_handler(
      [](coro_http_request &,
         coro_http_response &resp) -> async_simple::coro::Lazy<void> {
        resp.set_status_and_content(status_type::not_found, "no such route");
        co_return;
      });

  app::user_controller users;
  app::register_user_routes(server, users, api_prefix);

  server.sync_start();
  return 0;
}
