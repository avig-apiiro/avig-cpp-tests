// LEGACY Cinatra API (callback-based `http_server`), last shipped in tag v0.8.4 (Jan 2024); removed from master
// by commit "remove some files (#483)". Types: cinatra::http_server / http_ssl_server / http_server_<T, Pool>,
// handler signature (request&, response&). Still present in older vendored copies and in projects built on it.
//
// Expected endpoints:
//   GET  /                          -> lambda
//   POST /                          -> lambda
//   GET  /aspect, POST /aspect      -> lambda, aspects check{} + log_t{}
//   GET  /a                         -> person::foo   (member fn pointer, NO instance: default-constructed per call)
//   GET  /b, POST /b                -> person::foo1  (member fn pointer + instance pointer &p, aspect log_t)
//   GET  /numbers/(\d+)/test/(\d+)  -> lambda (raw regex, req.get_matches())
//   GET  /string/{:id}/test/{:name} -> lambda (legacy named params, req.get_query_value("id"))
//   GET  /pathinfo/*                -> lambda (legacy prefix wildcard: trailing '*')
//   GET  /ws, POST /ws              -> lambda   [WEBSOCKET] (req.on(ws_open / ws_message / ws_error, ...))
//   GET|POST <file path under ./www> -> built-in static handler  [STATIC] set_static_dir("./www") (fallback route)
//   (fallback, no path)             -> set_not_found_handler lambda

#include <iostream>
#include <thread>

#include "cinatra.hpp"  // legacy: cinatra.hpp -> cinatra/http_server.hpp

using namespace cinatra;

struct log_t {
  bool before(request &, response &) {
    std::cout << "before log\n";
    return true;
  }

  bool after(request &, response &res) {
    res.add_header("aaaa", "bbcc");
    return true;
  }
};

struct check {
  bool before(request &req, response &res) {
    if (req.get_header_value("name").empty()) {
      res.set_status_and_content(status_type::bad_request);
      return false;
    }
    return true;
  }
};

struct person {
  void foo(request &, response &res) { res.render_string("foo"); }
  void foo1(request &, response &res) { res.render_string("foo1"); }
};

int main() {
  http_server server(std::thread::hardware_concurrency());
  bool r = server.listen("0.0.0.0", "8080");
  if (!r) {
    return -1;
  }

  server.set_static_dir("./www");

  server.set_http_handler<GET, POST>("/", [](request &, response &res) {
    res.set_status_and_content(status_type::ok, "hello world");
  });

  server.set_http_handler<GET, POST>(
      "/aspect",
      [](request &, response &res) {
        res.set_status_and_content(status_type::ok, "hello world");
      },
      check{}, log_t{});

  person p{};
  server.set_http_handler<GET>("/a", &person::foo, enable_cache{false});
  server.set_http_handler<GET, POST>("/b", &person::foo1, &p, log_t{});

  server.set_http_handler<GET>(
      R"(/numbers/(\d+)/test/(\d+))", [](request &req, response &res) {
        std::cout << req.get_matches()[1] << " " << req.get_matches()[2] << "\n";
        res.set_status_and_content(status_type::ok, "numbers");
      });

  server.set_http_handler<GET>(
      "/string/{:id}/test/{:name}", [](request &req, response &res) {
        res.set_status_and_content(status_type::ok,
                                   std::string(req.get_query_value("name")));
      });

  server.set_http_handler<GET>("/pathinfo/*", [](request &req, response &res) {
    res.set_status_and_content(status_type::ok, std::string(req.get_url()));
  });

  // [WEBSOCKET]
  server.set_http_handler<GET, POST>("/ws", [](request &req, response &) {
    assert(req.get_content_type() == content_type::websocket);

    req.on(ws_open, [](request &) { std::cout << "websocket start\n"; });

    req.on(ws_message, [](request &req) {
      auto part_data = req.get_part_data();
      std::string str(part_data.data(), part_data.length());
      req.get_conn<cinatra::NonSSL>()->send_ws_string(std::move(str));
    });

    req.on(ws_error, [](request &) { std::cout << "websocket error\n"; });
  });

  server.set_not_found_handler([](request &, response &res) {
    res.set_status_and_content(status_type::not_found, "not found");
  });

  server.run();
  return 0;
}
