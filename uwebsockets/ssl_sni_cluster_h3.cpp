/*
 * uWebSockets v20.81.0 - SSLApp, SNI domain routers, LocalCluster (multi-threaded), H3App (experimental HTTP/3),
 * and a hand-written dispatch inside a catch-all route.
 *
 * Expected endpoints (METHOD path -> handler):
 *   --- secureApp (uWS::SSLApp, default / catch-all SNI router) ---
 *   GET     /*                    -> lambda
 *   POST    /api/login            -> AuthHandlers::login (static member function pointer)
 *   GET     /live                 -> WebSocket ws<LiveData>   [WEBSOCKET]
 *   --- secureApp after .domain("admin.example.com") (routes go to that host's router; host-scoped) ---
 *   GET     /*                    -> lambda               [host: admin.example.com]
 *   GET     /dashboard            -> lambda               [host: admin.example.com]
 *   --- LocalCluster: the same routes are registered on one App per thread ---
 *   GET     /cluster/ping         -> lambda
 *   GET     /cluster/*            -> lambda
 *   --- H3App (HTTP/3, header says "Do not rely on this API, it will change") ---
 *   GET     /h3                   -> lambda
 *   POST    /h3/upload            -> lambda
 *   --- hand-written routing (NO routing table): one ANY /* route with if/else on req->getUrl()/getMethod() ---
 *   ANY     /*                    -> lambda               (inner comparisons "/manual/a", "/manual/b" are NOT router entries)
 *
 * Non-routes: addServerName("admin.example.com", ...) (TLS host pattern), missingServerName, ClientApp::connect("ws://...") (client).
 */
#include "App.h"
#include "LocalCluster.h"

#ifdef LIBUS_USE_QUIC
#include "Http3App.h"
#endif

#include <iostream>
#include <string>
#include <string_view>

struct LiveData {
    int subscriptions = 0;
};

struct AuthHandlers {
    static void login(uWS::HttpResponse<true> *res, uWS::HttpRequest * /*req*/) {
        res->end("{\"token\":\"...\"}");
    }
};

static void runSecureApp() {
    uWS::SSLApp secureApp = uWS::SSLApp({
        .key_file_name = "misc/key.pem",
        .cert_file_name = "misc/cert.pem",
        .passphrase = "1234"
    }).get("/*", [](auto *res, auto * /*req*/) {
        res->end("Hello from the default context");
    }).post("/api/login", &AuthHandlers::login)
      .ws<LiveData>("/live", {
        .idleTimeout = 32,
        .open = [](auto *ws) {
            ws->getUserData()->subscriptions++;
            ws->subscribe("live");
        },
        .message = [](auto *ws, std::string_view message, uWS::OpCode opCode) {
            ws->send(message, opCode);
        }
    });

    /* SNI: addServerName creates a per-host router; domain() switches the "current router" for subsequent registrations. */
    secureApp.addServerName("admin.example.com", {
        .key_file_name = "misc/admin-key.pem",
        .cert_file_name = "misc/admin-cert.pem"
    }).domain("admin.example.com").get("/*", [](auto *res, auto * /*req*/) {
        res->end("Admin catch-all");
    }).get("/dashboard", [](auto *res, auto * /*req*/) {
        res->end("Admin dashboard");
    });

    secureApp.missingServerName([](const char *hostname) {
        std::cout << "Unknown SNI host: " << hostname << std::endl;
    });

    secureApp.listen(4443, [](auto *listenSocket) {
        if (listenSocket) {
            std::cout << "Listening on 4443" << std::endl;
        }
    }).run();
}

static void runCluster() {
    /* One SSLApp per hardware thread; the callback receives the app by reference. */
    uWS::LocalCluster({
        .key_file_name = "misc/key.pem",
        .cert_file_name = "misc/cert.pem",
        .passphrase = "1234"
    }, [](uWS::SSLApp &app) {
        app.get("/cluster/ping", [](auto *res, auto * /*req*/) {
            res->end("pong");
        }).get("/cluster/*", [](auto *res, auto * /*req*/) {
            res->end("cluster catch-all");
        }).listen(5000, [](auto * /*listenSocket*/) {});
    });
}

#ifdef LIBUS_USE_QUIC
static void runHttp3() {
    uWS::H3App({
        .key_file_name = "misc/key.pem",
        .cert_file_name = "misc/cert.pem",
        .passphrase = "1234"
    }).get("/h3", [](auto *res, auto * /*req*/) {
        res->end("Hello over HTTP/3");
    }).post("/h3/upload", [](auto *res, auto * /*req*/) {
        res->onAborted([]() {});
        res->onData([res](std::string_view /*chunk*/, bool isLast) {
            if (isLast) {
                res->end("uploaded");
            }
        });
    }).listen(9004, [](auto * /*listenSocket*/) {}).run();
}
#endif

static void runManualDispatch() {
    /* Hand-written routing: the library sees only ANY /*; sub-paths are string comparisons. */
    uWS::App().any("/*", [](auto *res, auto *req) {
        std::string_view url = req->getUrl();
        std::string_view method = req->getMethod(); /* lower-case, e.g. "get" */
        if (method == "get" && url == "/manual/a") {
            res->end("a");
        } else if (method == "post" && url == "/manual/b") {
            res->end("b");
        } else {
            res->writeStatus("404 Not Found")->end();
        }
    }).listen(6000, [](auto * /*listenSocket*/) {}).run();
}

int main(int argc, char **argv) {
    std::string mode = argc > 1 ? argv[1] : "secure";
    if (mode == "cluster") {
        runCluster();
    } else if (mode == "manual") {
        runManualDispatch();
#ifdef LIBUS_USE_QUIC
    } else if (mode == "h3") {
        runHttp3();
#endif
    } else {
        runSecureApp();
    }
}
