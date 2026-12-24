// nghttp2-asio (libnghttp2_asio) server API, nghttp2/nghttp2-asio main @ 2022-08-11 (configure.ac "0.1.0-DEV", no tagged release);
// identical to the libnghttp2_asio shipped in nghttp2 <= v1.51.0.
//
// There is NO HTTP method in the registration API: every handle() route accepts every method ("ANY").
// Methods are only distinguishable by string comparisons on req.method() inside the handler body.
// Patterns are Go net/http ServeMux style: exact match, or subtree (prefix) match when the pattern ends with '/'.
// No path parameters, no regex, no wildcards. No websocket support. Longest matching pattern wins.
//
// Expected endpoints:
//   ANY  /                      -> lambda (catch-all subtree: matches every path not matched by another pattern)      [STATIC FILES from docroot]
//   ANY  /hello                 -> lambda (exact)
//   GET  /items                 -> lambda (exact; checks req.method()=="GET", other methods -> 405)
//   POST /items                 -> same lambda (req.method()=="POST" branch)
//   ANY  /static/               -> lambda (subtree prefix /static/*)                                                    [STATIC FILES]
//   ANY  /static                -> implicit 301 redirect to /static/ (added by the library for every pattern ending in '/')
//   ANY  /health                -> health_check (free function)
//   ANY  /old-home              -> redirect_handler(301, "/hello") (library-provided handler)
//   ANY  /gone                  -> status_handler(410) (library-provided handler)
//   ANY  admin.example.com/     -> lambda (host-restricted subtree: only requests whose :authority is admin.example.com)
//   ANY  admin.example.com      -> implicit 301 redirect to / on that host
//   (res.push(ec, "GET", "/style.css") below is HTTP/2 server push, NOT a route)

#include <iostream>
#include <string>

#include <nghttp2/asio_http2_server.h>

using namespace nghttp2::asio_http2;
using namespace nghttp2::asio_http2::server;

void health_check(const request &req, const response &res) {
  res.write_head(200, {{"content-type", {"text/plain"}}});
  res.end("ok\n");
}

int main(int argc, char *argv[]) {
  boost::system::error_code ec;
  boost::asio::ssl::context tls(boost::asio::ssl::context::sslv23);

  tls.use_private_key_file("server.key", boost::asio::ssl::context::pem);
  tls.use_certificate_chain_file("server.crt");

  configure_tls_context_easy(ec, tls);

  std::string docroot = "/var/www";
  std::string style_css = "h1 { color: green; }";

  http2 server;
  server.num_threads(4);

  server.handle("/", [&docroot, &style_css](const request &req, const response &res) {
    auto path = percent_decode(req.uri().path);
    if (!check_path(path)) {
      res.write_head(404);
      res.end();
      return;
    }
    if (path == "/") {
      boost::system::error_code push_ec;
      auto push = res.push(push_ec, "GET", "/style.css");
      if (!push_ec) {
        push->write_head(200);
        push->end(style_css);
      }
      path = "/index.html";
    }
    res.write_head(200);
    res.end(file_generator(docroot + path));
  });

  server.handle("/hello", [](const request &req, const response &res) {
    res.write_head(200, {{"foo", {"bar"}}});
    res.end("hello, world\n");
  });

  server.handle("/items", [](const request &req, const response &res) {
    if (req.method() == "GET") {
      res.write_head(200, {{"content-type", {"application/json"}}});
      res.end("[]");
      return;
    }
    if (req.method() == "POST") {
      auto body = std::make_shared<std::string>();
      req.on_data([body, &res](const uint8_t *data, std::size_t len) {
        if (len == 0) {
          res.write_head(201);
          res.end(*body);
          return;
        }
        body->append(reinterpret_cast<const char *>(data), len);
      });
      return;
    }
    res.write_head(405, {{"allow", {"GET, POST"}}});
    res.end();
  });

  server.handle("/static/", [&docroot](const request &req, const response &res) {
    res.write_head(200);
    res.end(file_generator(docroot + req.uri().path));
  });

  server.handle("/health", health_check);

  server.handle("/old-home", redirect_handler(301, "/hello"));

  server.handle("/gone", status_handler(410));

  server.handle("admin.example.com/", [](const request &req, const response &res) {
    res.write_head(403);
    res.end("admin console disabled\n");
  });

  if (server.listen_and_serve(ec, tls, "localhost", "3000")) {
    std::cerr << "error: " << ec.message() << std::endl;
  }
}
