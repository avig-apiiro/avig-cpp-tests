// cpp-httplib v0.72.0 (yhirose/cpp-httplib, single header httplib.h) — server-side routing, all forms.
//
// Expected endpoints (METHOD path -> handler). Note: every Get() route also answers HEAD.
//   GET    /hi                         -> lambda (main.cpp)
//   GET    /health                     -> free function health_check
//   GET    /version                    -> free function version_handler (passed as &version_handler)
//   GET    /numbers/(\d+)              -> lambda              [regex route; capture via req.matches[1]]
//   GET    /users/:id                  -> lambda              [path param; req.path_params.at("id")]
//   GET    /users/:id/posts/:post_id   -> lambda              [two path params]
//   POST   /users                      -> lambda
//   PUT    /users/:id                  -> lambda
//   PATCH  /users/:id                  -> lambda
//   DELETE /users/:id                  -> lambda
//   OPTIONS /users                     -> lambda
//   POST   /upload                     -> lambda (ContentReader overload, 3 params)
//   PUT    /blobs/:name                -> lambda (ContentReader overload, 3 params)
//   GET    /files/(.*)                 -> lambda              [regex wildcard, matches across '/']
//   GET    /ping                       -> lambda              [chained registration]
//   POST   /echo                       -> lambda              [chained registration]
//   GET    /events                     -> lambda              [SSE stream via set_chunked_content_provider; still a plain GET]
//   GET    /stored                     -> stored_handler (httplib::Server::Handler variable)
//   PROPFIND /dav/:id                  -> lambda              [CustomRoute, method is a string argument]
//   REPORT  /dav/.*                    -> lambda              [CustomRoute + ContentReader overload, regex]
//   WEBSOCKET (GET upgrade) /ws        -> lambda              [WEBSOCKET route]
//   WEBSOCKET (GET upgrade) /ws/chat   -> lambda + SubProtocolSelector lambda [WEBSOCKET route]
//   GET    /hello-raw                  -> hand-written path comparison inside set_pre_routing_handler (no routing table entry)
//   STATIC GET/HEAD /          -> ./www               [STATIC mount, set_mount_point]
//   STATIC GET/HEAD /assets    -> ./public            [STATIC mount, set_mount_point with headers]
//   STATIC GET/HEAD /docs      -> ./docs              [STATIC mount, set_base_dir(dir, mount_point)]
//   + routes registered in api_server.cpp via register_admin_routes(svr, "/admin") (see that file)

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.h"

#include <iostream>
#include <string>
#include <vector>

#include "api_server.h"

using namespace httplib;

static void health_check(const Request & /*req*/, Response &res) {
  res.set_content(R"({"status":"ok"})", "application/json");
}

void version_handler(const httplib::Request &, httplib::Response &res) {
  res.set_content("0.72.0", "text/plain");
}

int main(int argc, char **argv) {
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
  httplib::SSLServer svr("./cert.pem", "./key.pem");
#else
  httplib::Server svr;
#endif

  if (!svr.is_valid()) {
    return 1;
  }

  svr.new_task_queue = [] { return new ThreadPool(8, 64); };

  // --- basic lambda handler ---
  svr.Get("/hi", [](const Request &, Response &res) {
    res.set_content("Hello World!", "text/plain");
  });

  // --- free function handlers (by name and by address) ---
  svr.Get("/health", health_check);
  svr.Get("/version", &version_handler);

  // --- regex route: any pattern containing . ^ $ | ( ) [ ] { } * + ? \ (and no "/:") becomes std::regex ---
  svr.Get(R"(/numbers/(\d+))", [&](const Request &req, Response &res) {
    auto numbers = req.matches[1];
    res.set_content(numbers, "text/plain");
  });

  // --- path params: ":name" segments (pattern contains "/:") ---
  svr.Get("/users/:id", [&](const Request &req, Response &res) {
    res.set_content(req.path_params.at("id"), "text/plain");
  });

  svr.Get("/users/:id/posts/:post_id", [](const Request &req, Response &res) {
    res.set_content(req.path_params.at("id") + "/" + req.path_params.at("post_id"), "text/plain");
  });

  // --- every built-in method registration function ---
  svr.Post("/users", [](const Request &req, Response &res) {
    res.status = StatusCode::Created_201;
    res.set_content(req.body, "application/json");
  });

  svr.Put("/users/:id", [](const Request &req, Response &res) {
    res.set_content(req.body, "application/json");
  });

  svr.Patch("/users/:id", [](const Request &req, Response &res) {
    res.set_content(req.body, "application/json");
  });

  svr.Delete("/users/:id", [](const Request &, Response &res) {
    res.status = StatusCode::NoContent_204;
  });

  svr.Options("/users", [](const Request &, Response &res) {
    res.set_header("Allow", "GET, POST, OPTIONS");
  });

  // --- ContentReader overload (Post/Put/Patch/Delete/CustomRoute only): 3-parameter handler ---
  svr.Post("/upload", [&](const Request &req, Response &res, const ContentReader &content_reader) {
    std::string body;
    content_reader([&](const char *data, size_t data_length) {
      body.append(data, data_length);
      return true;
    });
    res.set_content(std::to_string(body.size()), "text/plain");
  });

  svr.Put("/blobs/:name",
          [](const httplib::Request &req, httplib::Response &res,
             const httplib::ContentReader &reader) {
            std::vector<FormData> items;
            reader(
                [&](const FormData &item) {
                  items.push_back(item);
                  return true;
                },
                [&](const char *data, size_t len) {
                  items.back().content.append(data, len);
                  return true;
                });
            res.set_content(req.path_params.at("name"), "text/plain");
          });

  // --- regex wildcard ---
  svr.Get("/files/(.*)", [](const Request &req, Response &res) {
    res.set_content(req.matches[1], "text/plain");
  });

  // --- chained registration: every registration returns Server& ---
  svr.Get("/ping", [](const Request &, Response &res) { res.set_content("pong", "text/plain"); })
      .Post("/echo", [](const Request &req, Response &res) { res.set_content(req.body, "text/plain"); });

  // --- Server-Sent Events: an ordinary GET whose response is a chunked stream ---
  svr.Get("/events", [&](const Request &, Response &res) {
    res.set_chunked_content_provider("text/event-stream", [](size_t, DataSink &sink) {
      std::string msg = "data: tick\n\n";
      sink.write(msg.data(), msg.size());
      return true;
    });
  });

  // --- handler stored in a variable of the library's handler type ---
  Server::Handler stored_handler = [](const Request &, Response &res) {
    res.set_content("stored", "text/plain");
  };
  svr.Get("/stored", stored_handler);

  // --- custom (non built-in) HTTP methods, since v0.54.0 ---
  svr.CustomRoute("PROPFIND", "/dav/:id", [](const Request &req, Response &res) {
    res.status = StatusCode::MultiStatus_207;
    res.set_content("<multistatus id=\"" + req.path_params.at("id") + "\"/>", "application/xml");
  });

  svr.CustomRoute("REPORT", "/dav/.*",
                  [](const Request &, Response &res, const ContentReader &content_reader) {
                    std::string body;
                    content_reader([&](const char *d, size_t n) {
                      body.append(d, n);
                      return true;
                    });
                    res.set_content(body, "application/xml");
                  });

  // --- WEBSOCKET routes (HTTP GET + Upgrade only) ---
  svr.WebSocket("/ws", [](const Request &req, ws::WebSocket &ws) {
    std::string msg;
    while (ws.read(msg)) {
      ws.send("echo: " + msg);
    }
  });

  svr.WebSocket(
      "/ws/chat",
      [](const Request &, ws::WebSocket &ws) {
        std::string msg;
        while (ws.read(msg)) {
          ws.send(msg);
        }
      },
      [](const std::vector<std::string> &protocols) -> std::string {
        for (const auto &p : protocols) {
          if (p == "chat") {
            return p;
          }
        }
        return "";
      });

  // --- hand-written routing inside a hook: NOT in any routing table ---
  svr.set_pre_routing_handler([](const Request &req, Response &res) {
    if (req.path == "/hello-raw" && req.method == "GET") {
      res.set_content("world", "text/plain");
      return Server::HandlerResponse::Handled;
    }
    return Server::HandlerResponse::Unhandled;
  });

  // --- STATIC file mounts (GET/HEAD only); checked BEFORE the route table ---
  if (!svr.set_mount_point("/", "./www")) {
    std::cerr << "./www missing" << std::endl;
  }
  svr.set_mount_point("/assets", "./public", {{"Cache-Control", "max-age=3600"}});
  svr.set_base_dir("./docs", "/docs");
  svr.set_file_extension_and_mimetype_mapping("cpp", "text/x-c");

  // --- non-endpoint hooks (not routes) ---
  svr.set_error_handler([](const Request &, Response &res) {
    res.set_content("error " + std::to_string(res.status), "text/plain");
  });
  svr.set_logger([](const Request &req, const Response &res) {
    std::cout << req.method << " " << req.path << " " << res.status << std::endl;
  });

  // --- routes registered in another translation unit ---
  register_admin_routes(svr, "/admin");

  svr.listen("0.0.0.0", argc > 1 ? std::stoi(argv[1]) : 8443);
}
