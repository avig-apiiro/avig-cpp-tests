// libhv v1.3.4 (latest release, 2025-10-25); also valid on master (Dec 2026).
// Include style: installed headers live in <prefix>/include/hv/, so "hv/HttpServer.h" (or "HttpServer.h" with -I.../include/hv).
//
// Expected endpoints. Main service base_url = "/api/v1" in code, OVERRIDDEN by etc/httpd.conf `base_url` if set (see httpd.conf):
//   GET     /api/v1/ping                     -> ping                (free function, http_sync_handler)
//   HEAD    /api/v1/ping                     -> ping
//   GET     /api/v1/health                   -> health              (free function, http_ctx_handler)
//   POST    /api/v1/echo                     -> lambda
//   PUT     /api/v1/items/:id                -> lambda              (path param style 1 ":id")
//   PATCH   /api/v1/items/{id}               -> lambda              (path param style 2 "{id}")
//   DELETE  /api/v1/items/:id                -> lambda              (method is spelled Delete(), not DELETE())
//   OPTIONS /api/v1/items                    -> lambda              (Handle("OPTIONS", ...): method as a string)
//   HEAD|GET|POST|PUT|DELETE|PATCH /api/v1/any -> lambda            (Any(): 6 methods, NOT OPTIONS)
//   GET     /api/v1/files/*                  -> lambda              (wildcard: prefix "/files/", any suffix)
//   GET     /api/v1/*.json                   -> lambda              (wildcard: prefix "/", suffix ".json")
//   GET     /api/v1/async                    -> lambda              (http_async_handler)
//   POST    /api/v1/upload/{filename}        -> recvLargeFile       (http_state_handler, streaming body)
//   POST    /api/v1/raw                      -> lambda              (low-level AddRoute(path, HTTP_POST, handler))
//   GET     /api/v1/users                    -> UserController::list     (routes.cpp, lambda capturing this)
//   GET     /api/v1/users/:id                -> UserController::get      (routes.cpp, std::bind member fn)
//   POST    /api/v1/users                    -> UserController::create   (routes.cpp, std::bind member fn)
//   DELETE  /api/v1/users/{id}               -> UserController::remove   (routes.cpp, static member fn pointer)
//   GET     /api/v1/v2/orders                -> listOrders               (routes.cpp, manual prefix concatenation)
//   POST    /api/v1/v2/orders/:id/cancel     -> cancelOrder              (routes.cpp, manual prefix concatenation)
//   ANY     /api/v1/script/*                 -> Lua/JS scripts in examples/scripts (master only, WITH_LUA/WITH_JS)
//   [STATIC] GET|HEAD /*         -> ./html        (Static; base_url NOT applied; only when no API route matched)
//   [STATIC] GET|HEAD /assets/*  -> ./public/assets
//   [STATIC] GET|HEAD /downloads/ (directory listing via index_of)
//   [PROXY]  any method /httpbin/* -> http://httpbin.org/*   (reverse proxy; base_url NOT applied)
//   [WEBSOCKET] GET (Upgrade: websocket) on ANY path -> ws.onopen/onmessage/onclose; path only checked by hand in onopen ("/ws")
// Admin service (second server, port 9090), base_url = "/admin":
//   GET     /admin/stats                     -> lambda
//   POST    /admin/reload                    -> lambda

#include "hv/HttpServer.h"
#include "hv/WebSocketServer.h"
#include "hv/hasync.h"
#include "hv/iniparser.h"

#include "routes.h"

using namespace hv;

static int ping(HttpRequest* req, HttpResponse* resp) {
    return resp->String("pong");
}

static int health(const HttpContextPtr& ctx) {
    return ctx->send("ok");
}

static int recvLargeFile(const HttpContextPtr& ctx, http_parser_state state, const char* data, size_t size) {
    if (state == HP_MESSAGE_COMPLETE) {
        return ctx->send("uploaded " + ctx->param("filename"));
    }
    return HTTP_STATUS_UNFINISHED;
}

int main(int argc, char** argv) {
    IniParser ini;
    ini.LoadFromFile("etc/httpd.conf");

    HttpService router;
    router.base_url = "/api/v1";
    std::string configured_base = ini.GetValue("base_url");
    if (!configured_base.empty()) {
        router.base_url = configured_base;
    }

    // handler chain: headerHandler -> preprocessor -> middleware -> processor(router -> static -> errorHandler) -> postprocessor
    router.preprocessor = [](HttpRequest* req, HttpResponse* resp) {
        req->ParseBody();
        return HTTP_STATUS_NEXT;
    };
    router.postprocessor = [](HttpRequest* req, HttpResponse* resp) {
        resp->SetHeader("X-Server", "demo");
        return resp->status_code;
    };
    router.errorHandler = [](const HttpContextPtr& ctx) {
        return ctx->send("{\"error\":\"not found\"}", APPLICATION_JSON);
    };
    router.Use([](HttpRequest* req, HttpResponse* resp) {
        if (req->GetHeader("Authorization").empty() && req->Path() != "/api/v1/ping") {
            return HTTP_STATUS_UNAUTHORIZED;
        }
        return HTTP_STATUS_NEXT;
    });
    router.AllowCORS();

    // [STATIC] mounts: prefix -> directory. Matched against the full request path (no base_url).
    router.Static("/", "./html");
    router.Static("/assets", "./public/assets");
    router.index_of = "/downloads/";
    router.document_root = "./html";

    // [PROXY] reverse proxy: prefix -> upstream URL. Also loadable from the [proxy] section of httpd.conf.
    router.Proxy("/httpbin/", "http://httpbin.org/");

    router.GET("/ping", ping);
    router.HEAD("/ping", ping);
    router.GET("/health", health);

    router.POST("/echo", [](const HttpContextPtr& ctx) {
        return ctx->send(ctx->body(), ctx->type());
    });

    router.PUT("/items/:id", [](HttpRequest* req, HttpResponse* resp) {
        return resp->Json(hv::Json{{"updated", req->GetParam("id")}});
    });

    router.PATCH("/items/{id}", [](const HttpContextPtr& ctx) {
        return ctx->send("patched " + ctx->param("id"));
    });

    router.Delete("/items/:id", [](const HttpContextPtr& ctx) {
        return 204;
    });

    router.Handle("OPTIONS", "/items", [](HttpRequest* req, HttpResponse* resp) {
        resp->SetHeader("Allow", "GET, PUT, PATCH, DELETE");
        return 204;
    });

    router.Any("/any", [](HttpRequest* req, HttpResponse* resp) {
        return resp->String(http_method_str(req->method));
    });

    router.GET("/files/*", [](HttpRequest* req, HttpResponse* resp) {
        return resp->String(req->path);
    });

    router.GET("/*.json", [](HttpRequest* req, HttpResponse* resp) {
        return resp->String("{}");
    });

    router.GET("/async", [](const HttpRequestPtr& req, const HttpResponseWriterPtr& writer) {
        writer->Begin();
        writer->WriteHeader("Content-Type", "text/plain");
        writer->WriteBody("async response\n");
        writer->End();
    });

    router.POST("/upload/{filename}", recvLargeFile);

    router.AddRoute("/raw", HTTP_POST, http_handler([](HttpRequest* req, HttpResponse* resp) {
        return resp->String("raw");
    }));

    RegisterUserRoutes(router);
    RegisterOrderRoutes(&router, "/v2");

#if defined(WITH_LUA) || defined(WITH_JS)
    // master only (not in v1.3.4): Any("/script/*") dispatching to <dir>/<name>.lua|.js
    router.Script("/script/", "examples/scripts");
#endif

    // [WEBSOCKET] WebSocketService has no path: every "Upgrade: websocket" request on this server lands here.
    WebSocketService ws;
    ws.setPingInterval(10000);
    ws.onopen = [](const WebSocketChannelPtr& channel, const HttpRequestPtr& req) {
        if (req->Path() != "/ws") {
            channel->close();
        }
    };
    ws.onmessage = [](const WebSocketChannelPtr& channel, const std::string& msg) {
        channel->send(msg);
    };
    ws.onclose = [](const WebSocketChannelPtr& channel) {
    };

    WebSocketServer server;
    server.registerHttpService(&router);
    server.registerWebSocketService(&ws);
    server.setPort(8080, 8443);
    server.setThreadNum(4);
    server.start();

    // Second, independent service on another port: its own base_url and routing table.
    HttpService admin;
    admin.base_url = "/admin";
    admin.GET("/stats", [&server](HttpRequest* req, HttpResponse* resp) {
        return resp->Json(hv::Json{{"connections", server.connectionNum()}});
    });
    admin.POST("/reload", [](const HttpContextPtr& ctx) {
        return ctx->send("reloaded");
    });

    HttpServer admin_server;
    admin_server.service = &admin;     // C-struct style field assignment (http_server_t::service)
    admin_server.port = 9090;
    admin_server.run();                // blocks

    hv::async::cleanup();
    return 0;
}
