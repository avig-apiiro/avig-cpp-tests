/*
 * uWebSockets v20.81.0 (uNetworking/uWebSockets, src/App.h) - main application.
 *
 * Expected endpoints (METHOD path -> handler):
 *   GET     /                          -> lambda (inline)
 *   GET     /health                    -> handleHealth (free function pointer)
 *   POST    /echo                      -> lambda (reads body via res->onData)
 *   PUT     /items/:id                 -> lambda
 *   DELETE  /items/:id                 -> lambda               (registered with .del, not .delete)
 *   PATCH   /items/:id                 -> lambda
 *   OPTIONS /*                         -> lambda               (CORS preflight, wildcard)
 *   HEAD    /health                    -> handleHealthHead (free function pointer)
 *   CONNECT /tunnel                    -> lambda               (HTTP CONNECT route, NOT a client connect)
 *   TRACE   /trace                     -> lambda
 *   ANY     /legacy/*                  -> lambda               (.any = every method, lowest priority)
 *   GET     /candy/:kind/:flavor       -> lambda               (path params, read by name or index)
 *   GET     /metrics                   -> MetricsHandler{} (functor object)
 *   GET     /stats                     -> StatsService::handleStats (member function wrapped in lambda)
 *   GET     /stats/reset               -> StatsService::handleReset (member function via std::bind)
 *   GET     /cached/*                  -> lambda               (HttpCache overload: 3rd arg HttpCacheOptions)
 *   GET     /static/*                  -> lambda -> AsyncFileStreamer::streamFile   [STATIC FILES, hand-written - no built-in mount]
 *   GET     /api/v2/status             -> lambda               (prefix built by string concatenation: API_PREFIX + "/status")
 *   GET     /api/v2/version            -> lambda               (same)
 *   GET     /chat                      -> WebSocket upgrade  ws<ChatUserData>   [WEBSOCKET]
 *   GET     /chat                      -> lambda (plain GET on same pattern; reached when not an upgrade - ws route yields)
 *   GET     /notify/:channel           -> WebSocket upgrade  ws<NotifyData>     [WEBSOCKET]
 *   POST    /users                     -> UserController::create        (registered in user_routes.hpp, prefix "/users")
 *   GET     /users                     -> UserController::list
 *   GET     /users/:id                 -> UserController::get
 *   DELETE  /users/:id                 -> UserController::remove
 *   GET     /*                         -> lambda               (catch-all 404, wildcard; lowest specificity)
 *   (removed) GET /old                 -> nullptr handler removes the route - NOT an endpoint
 *
 *  Non-routes in this file: listen(...), filter(...), publish("topic"...), Loop::get(), listen(options, cb, "/tmp/uws.sock") (unix socket path).
 */
#include "App.h"                      /* in-tree / submodule layout; vcpkg installs it as <uwebsockets/App.h> */
#include "helpers/AsyncFileStreamer.h" /* from uWebSockets examples/helpers (not part of the library) */

#include "user_routes.hpp"

#include <functional>
#include <iostream>
#include <string>

static const std::string API_PREFIX = "/api/v2";

/* Free functions as handlers: must match void(HttpResponse<SSL> *, HttpRequest *) for the chosen SSL flag. */
void handleHealth(uWS::HttpResponse<false> *res, uWS::HttpRequest * /*req*/) {
    res->writeHeader("Content-Type", "application/json")->end("{\"status\":\"ok\"}");
}

void handleHealthHead(uWS::HttpResponse<false> *res, uWS::HttpRequest * /*req*/) {
    res->endWithoutBody();
}

/* Functor class used as a handler object. */
struct MetricsHandler {
    void operator()(uWS::HttpResponse<false> *res, uWS::HttpRequest * /*req*/) {
        res->end("requests_total 42\n");
    }
};

/* Class with member-function handlers; uWS cannot take a member-function pointer directly,
 * so it is wrapped in a lambda or std::bind. */
class StatsService {
public:
    void handleStats(uWS::HttpResponse<false> *res, uWS::HttpRequest *req) {
        res->end(std::string("stats for ") + std::string(req->getQuery("window")));
    }

    void handleReset(uWS::HttpResponse<false> *res, uWS::HttpRequest * /*req*/) {
        counter = 0;
        res->end("reset");
    }

private:
    int counter = 0;
};

struct ChatUserData {
    std::string nickname;
};

struct NotifyData {
    std::string channel;
};

int main() {
    AsyncFileStreamer fileStreamer("./public");
    StatsService stats;

    uWS::App app;

    app.get("/", [](auto *res, auto * /*req*/) {
        res->end("Hello world!");
    }).get("/health", handleHealth)
      .post("/echo", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->onData([res, body = std::string()](std::string_view chunk, bool isLast) mutable {
            body.append(chunk);
            if (isLast) {
                res->end(body);
            }
        });
    }).put("/items/:id", [](auto *res, auto *req) {
        res->end(std::string("replaced ") + std::string(req->getParameter("id")));
    }).del("/items/:id", [](auto *res, auto *req) {
        res->end(std::string("deleted ") + std::string(req->getParameter(0)));
    }).patch("/items/:id", [](auto *res, auto *req) {
        res->end(std::string("patched ") + std::string(req->getParameter("id")));
    }).options("/*", [](auto *res, auto * /*req*/) {
        res->writeHeader("Access-Control-Allow-Origin", "*")
           ->writeHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH")
           ->end();
    }).head("/health", handleHealthHead)
      .connect("/tunnel", [](auto *res, auto * /*req*/) {
        res->writeStatus("405 Method Not Allowed")->end();
    }).trace("/trace", [](auto *res, auto * /*req*/) {
        res->end("trace");
    }).any("/legacy/*", [](auto *res, auto *req) {
        res->end(std::string("legacy ") + std::string(req->getMethod()) + " " + std::string(req->getUrl()));
    });

    app.get("/candy/:kind/:flavor", [](auto *res, auto *req) {
        res->write("kind=");
        res->write(req->getParameter("kind"));
        res->write(" flavor=");
        res->end(req->getParameter(1));
    });

    app.get("/metrics", MetricsHandler{});

    app.get("/stats", [&stats](auto *res, auto *req) {
        stats.handleStats(res, req);
    });
    app.get("/stats/reset", std::bind(&StatsService::handleReset, &stats, std::placeholders::_1, std::placeholders::_2));

    /* HttpCache overload of get (TemplatedApp inherits HttpCache<TemplatedApp<SSL>>): third argument enables microcaching. */
    app.get("/cached/*", [](auto *res, auto * /*req*/) {
        res->end("expensive response");
    }, {
        .lowerExpiry = 1,
        .upperExpiry = 5
    });

    /* STATIC FILES: uWS has no static-mount API; a wildcard GET route streams files by URL. */
    app.get("/static/*", [&fileStreamer](auto *res, auto *req) {
        fileStreamer.streamFile(res, req->getUrl());
    });

    /* No route groups in uWS: prefixes are plain string concatenation at the call site. */
    app.get(API_PREFIX + "/status", [](auto *res, auto * /*req*/) {
        res->end("{\"up\":true}");
    });
    app.get(API_PREFIX + "/version", [](auto *res, auto * /*req*/) {
        res->end("{\"version\":\"2.0.0\"}");
    });

    /* WEBSOCKET route: template argument = per-socket user data, second argument = WebSocketBehavior designated initializer.
     * Internally registers GET <pattern> at HIGH priority; non-upgrade requests yield to the next GET handler. */
    app.ws<ChatUserData>("/chat", {
        .compression = uWS::SHARED_COMPRESSOR,
        .maxPayloadLength = 16 * 1024,
        .idleTimeout = 60,
        .open = [](auto *ws) {
            ws->subscribe("chat");
        },
        .message = [](auto *ws, std::string_view message, uWS::OpCode opCode) {
            ws->publish("chat", message, opCode);
        },
        .close = [](auto * /*ws*/, int /*code*/, std::string_view /*message*/) {
        }
    });
    app.get("/chat", [](auto *res, auto * /*req*/) {
        res->end("Connect with a WebSocket client");
    });

    /* WEBSOCKET route with explicit upgrade handler and a path parameter. */
    app.ws<NotifyData>("/notify/:channel", {
        .upgrade = [](auto *res, auto *req, auto *context) {
            res->template upgrade<NotifyData>(
                {.channel = std::string(req->getParameter("channel"))},
                req->getHeader("sec-websocket-key"),
                req->getHeader("sec-websocket-protocol"),
                req->getHeader("sec-websocket-extensions"),
                context);
        },
        .open = [](auto *ws) {
            ws->subscribe(ws->getUserData()->channel);
        }
    });

    /* Routes registered by a helper in another file, with a string prefix. */
    registerUserRoutes(app, "/users");

    /* Passing nullptr removes a previously registered route (not an endpoint). */
    app.get("/old", [](auto *res, auto * /*req*/) { res->end("old"); });
    app.get("/old", nullptr);

    /* Catch-all; static routes > parameter routes > wildcard, regardless of registration order. */
    app.get("/*", [](auto *res, auto * /*req*/) {
        res->writeStatus("404 Not Found")->end("Not found");
    });

    /* Not routes. */
    app.filter([](auto * /*res*/, int /*count*/) {});
    app.listen(3000, [](auto *listenSocket) {
        if (listenSocket) {
            std::cout << "Listening on port 3000" << std::endl;
        }
    });
    app.listen(LIBUS_LISTEN_DEFAULT, [](auto * /*listenSocket*/) {}, "/tmp/uws.sock");

    app.run();
}
