// libhttpserver 2.0.1 (etr/libhttpserver, released 2026-10-09) - v2 API.
// Main translation unit: lambda routes, runtime-method routes, class resources,
// prefix ("family") match, regex paths, WebSocket, and a cross-file registration helper.
//
// Expected endpoints:
//   GET     /hello                               -> lambda (main)
//   POST    /hello                               -> lambda (main)
//   PUT     /items/{id}                          -> lambda (main)
//   DELETE  /items/{id|[0-9]+}                   -> lambda (main)
//   PATCH   /items/{id|[0-9]+}                   -> lambda (main)
//   OPTIONS /items                               -> lambda (main)
//   HEAD    /ping                                -> lambda (main)
//   GET     /health                              -> health_check (free function)
//   GET     /users/{id}                          -> user_controller::get_user (member fn via std::bind)
//   POST    /users                               -> user_controller::create_user (member fn via lambda capture)
//   GET     /info                                -> lambda (route with method_set get|head)
//   HEAD    /info                                -> lambda (route with method_set get|head)
//   TRACE   /debug/trace                         -> lambda (route single http_method)
//   <runtime method from table> /admin/reload    -> lambda (route(m, ...) with m from a config table; method not statically known)
//   GET     /count                               -> counter::render_get
//   POST    /count                               -> counter::render_post
//   ANY     /echo                                -> echo_path_resource::render (no method restriction, overrides render())
//   ANY     /with_regex_[0-9]+                   -> echo_path_resource::render (plain regex path, same instance)
//   ANY     /family/*  (prefix: /family and below) -> echo_path_resource::render (register_prefix)
//   GET     /readonly                            -> read_only_resource::render_get (disallow_all + set_allowing(get))
//   HEAD    /readonly                            -> read_only_resource::render (allowed, not overridden -> falls back to render())
//   GET     /static/*  (prefix, STATIC FILES)    -> static_files_resource::render_get (serves http_response::file)
//   WS      /ws                                  -> echo_ws_handler (WEBSOCKET: on_open/on_message/on_close)
//   + every endpoint registered by register_api_routes(ws) in api_routes.cpp

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include <httpserver.hpp>

#include "api_controllers.hpp"

namespace hs = httpserver;

hs::http_response health_check(const hs::http_request&) {
    return hs::http_response::string("ok");
}

class counter : public hs::http_resource {
 public:
    hs::http_response render_get(const hs::http_request&) override {
        return hs::http_response::string(std::to_string(n_));
    }
    hs::http_response render_post(const hs::http_request&) override {
        ++n_;
        return hs::http_response::string(std::to_string(n_)).with_status(201);
    }

 private:
    int n_ = 0;
};

class echo_path_resource : public hs::http_resource {
 public:
    hs::http_response render(const hs::http_request& req) override {
        return hs::http_response::string("Your URL: " + std::string(req.get_path()));
    }
};

class read_only_resource : public hs::http_resource {
 public:
    read_only_resource() {
        disallow_all();
        set_allowing(hs::http_method::get, true);
        set_allowing(hs::http_method::head, true);
    }
    hs::http_response render_get(const hs::http_request&) override {
        return hs::http_response::string("read only");
    }
    hs::http_response render(const hs::http_request&) override {
        return hs::http_response::empty();
    }
};

class static_files_resource : public hs::http_resource {
 public:
    static_files_resource() {
        disallow_all();
        set_allowing(hs::http_method::get, true);
    }
    hs::http_response render_get(const hs::http_request& req) override {
        return hs::http_response::file("./public" + std::string(req.get_path()));
    }
};

class echo_ws_handler : public hs::websocket_handler {
 public:
    void on_open(hs::websocket_session& session) override {
        session.send_text("welcome");
    }
    void on_message(hs::websocket_session& session, std::string_view msg) override {
        session.send_text("Echo: " + std::string(msg));
    }
    void on_close(hs::websocket_session&, uint16_t, const std::string&) override {}
};

struct runtime_route {
    hs::http_method method;
    const char* path;
};

int main() {
    hs::webserver ws{hs::create_webserver(8080).regex_checking(true)};

    // --- Lambda form: one call per verb, exact or parameterised path ---
    ws.on_get("/hello", [](const hs::http_request&) {
        return hs::http_response::string("GET hello");
    });
    ws.on_post("/hello", [](const hs::http_request&) {
        return hs::http_response::string("POST hello");
    });
    ws.on_put("/items/{id}", [](const hs::http_request& req) {
        return hs::http_response::string("put " + std::string(req.get_arg("id")));
    });
    ws.on_delete("/items/{id|[0-9]+}", [](const hs::http_request&) {
        return hs::http_response::empty().with_status(204);
    });
    ws.on_patch("/items/{id|[0-9]+}", [](const hs::http_request&) {
        return hs::http_response::string("patched");
    });
    ws.on_options("/items", [](const hs::http_request&) {
        return hs::http_response::empty().with_header("Allow", "OPTIONS, PUT");
    });
    ws.on_head("/ping", [](const hs::http_request&) {
        return hs::http_response::empty();
    });

    // --- Free function and member functions as handlers ---
    ws.on_get("/health", health_check);

    auto users = std::make_shared<user_controller>();
    ws.on_get("/users/{id}", std::bind(&user_controller::get_user, users, std::placeholders::_1));
    ws.on_post("/users", [users](const hs::http_request& req) {
        return users->create_user(req);
    });

    // --- route(): method_set (bitwise-or of http_method) or a single http_method ---
    ws.route(hs::http_method::get | hs::http_method::head, "/info", [](const hs::http_request&) {
        return hs::http_response::string("info");
    });
    ws.route(hs::http_method::trace, "/debug/trace", [](const hs::http_request&) {
        return hs::http_response::string("trace");
    });

    const runtime_route table[] = {{hs::http_method::post, "/admin/reload"}};
    for (const auto& r : table) {
        ws.route(r.method, r.path, [](const hs::http_request&) {
            return hs::http_response::string("reloaded");
        });
    }

    // --- Class form: register_path (exact) / register_prefix (subtree) ---
    ws.register_path("/count", std::make_unique<counter>());

    auto echo = std::make_shared<echo_path_resource>();
    ws.register_path("/echo", echo);
    ws.register_path("/with_regex_[0-9]+", echo);
    ws.register_prefix("/family", echo);

    ws.register_path("/readonly", std::make_unique<read_only_resource>());

    // STATIC FILES: there is no built-in static mount; a prefix resource returning http_response::file is the idiom.
    ws.register_prefix("/static", std::make_unique<static_files_resource>());

    // WEBSOCKET
    ws.register_ws_resource("/ws", std::make_unique<echo_ws_handler>());

    // --- Cross-file registration helper (defined in api_routes.cpp) ---
    register_api_routes(ws);

    ws.start(true);
    return 0;
}
