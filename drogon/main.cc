// Drogon v1.9.14 (drogonframework/drogon, latest release 2026-10-12) - imperative registration on the app singleton.
//
// Expected endpoints registered in THIS file ("ANY" = no HttpMethod constraint => all methods Get..Move are accepted):
//   GET     /                                   -> lambda (main)
//   GET     /user/{user-name}                   -> lambda (main)              path param, named placeholder
//   GET     /hello                              -> lambda (main)              "?user={name}" is query mapping, not part of the route
//   ANY     /anything                           -> lambda (main)              no method list => every method
//   GET,OPTIONS /hello-cors                     -> lambda (main)
//   POST    /users/{1}/books/{2}                -> lambda (main)              positional placeholders
//   GET     /files/.*                           -> lambda (main)              regex inside a plain pattern
//   GET     /orders/([0-9]+)                    -> lambda (main)              registerHandlerViaRegex
//   GET     /num_users                          -> coroutine lambda -> Task<HttpResponsePtr>
//   GET     /ping                               -> free function ping (function pointer)
//   GET     /version                            -> free function version (no '&')
//   GET     /health/live                        -> HealthHandlers::live (member-function pointer, non-controller class)
//   DELETE  /cache                              -> lambda stored in variable clearCache
//   GET     /a                                  -> lambda (chained call, 1st)
//   GET     /b                                  -> lambda (chained call, 2nd)
//   PUT     /settings                           -> lambda via `auto &app = drogon::app();`
//   POST    /login                              -> lambda via HttpAppFramework::instance(), middleware "LoginFilter"
//   GET     /admin/stats                        -> lambda (registerAdminRoutes helper, receives HttpAppFramework&)
//   POST    /admin/reindex                      -> lambda (registerAdminRoutes helper)
//   GET,POST /userinfo                          -> HttpSimpleController "UserInfoCtrl" (class looked up by string name)
//   WS      /ws/notify                          -> WebSocketController "NotifyWs" (registered by string name)  [WEBSOCKET]
//   WS      /ws/room/[a-z]+                     -> WebSocketController "NotifyWs" via regex                     [WEBSOCKET]
//   (routes of api::v1::Reports become live here via registerController, see api_v1_Users.h)
//   STATIC  GET /assets/*                       -> addALocation("/assets", ...)                                 [STATIC]
//   STATIC  GET /*  (document root ./public)    -> setDocumentRoot                                              [STATIC]
//   FALLBACK                                    -> setDefaultHandler lambda (catch-all when nothing matches)
//
// Paths are matched case-insensitively by the router (lower-cased internally).
#include <drogon/drogon.h>
#include <drogon/WebSocketController.h>
#include "api_v1_Users.h"

using namespace drogon;

static void ping(const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback)
{
    auto resp = HttpResponse::newHttpResponse();
    resp->setBody("pong");
    callback(resp);
}

static void version(const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback)
{
    callback(HttpResponse::newHttpResponse());
}

struct HealthHandlers
{
    void live(const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback)
    {
        callback(HttpResponse::newHttpResponse());
    }
};

void registerAdminRoutes(drogon::HttpAppFramework &fw)
{
    fw.registerHandler("/admin/stats",
                       [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
                           callback(HttpResponse::newHttpResponse());
                       },
                       {Get, "AdminOnly"});
    fw.registerHandler("/admin/reindex",
                       [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
                           callback(HttpResponse::newHttpResponse());
                       },
                       {drogon::Post});
}

int main()
{
    // Optional: config file (JSON or YAML) can add simple-controller routes, static locations, plugins (see config.json).
    app().loadConfigFile("./config.json");

    app().registerHandler(
        "/",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
            auto resp = HttpResponse::newHttpResponse();
            resp->setBody("Hello, World!");
            callback(resp);
        },
        {Get});

    app().registerHandler(
        "/user/{user-name}",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback, const std::string &name) {
            auto resp = HttpResponse::newHttpResponse();
            resp->setBody("Hello, " + name + "!");
            callback(resp);
        },
        {Get});

    app().registerHandler(
        "/hello?user={user-name}",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback, const std::string &name) {
            callback(HttpResponse::newHttpResponse());
        },
        {Get});

    // No constraints vector => all HTTP methods are accepted.
    app().registerHandler("/anything",
                          [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
                              callback(HttpResponse::newHttpResponse());
                          });

    app().registerHandler(
        "/hello-cors",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
            callback(HttpResponse::newHttpResponse());
        },
        {Get, Options});

    app().registerHandler(
        "/users/{1}/books/{2}",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback, int userId, int bookId) {
            callback(HttpResponse::newHttpResponse());
        },
        {HttpMethod::Post});

    // Regex outside {} in an ordinary pattern is allowed.
    app().registerHandler(
        "/files/.*",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
            callback(HttpResponse::newHttpResponse());
        },
        {Get});

    // Full regex; each capture group is passed to the handler in order.
    app().registerHandlerViaRegex(
        "/orders/([0-9]+)",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback, int orderId) {
            callback(HttpResponse::newHttpResponse());
        },
        {Get});

    // C++20 coroutine handler; the optional 4th argument is a handler name used only for logging/introspection.
    app().registerHandler(
        "/num_users",
        [](HttpRequestPtr req) -> Task<HttpResponsePtr> {
            auto result = co_await app().getDbClient()->execSqlCoro("SELECT COUNT(*) FROM users;");
            auto resp = HttpResponse::newHttpResponse();
            resp->setBody(std::to_string(result[0][0].as<size_t>()));
            co_return resp;
        },
        {Get},
        "numUsers");

    app().registerHandler("/ping", &ping, {Get});
    app().registerHandler("/version", version, {Get});
    app().registerHandler("/health/live", &HealthHandlers::live, {Get});

    auto clearCache = [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
        callback(HttpResponse::newHttpResponse());
    };
    app().registerHandler("/cache", clearCache, {Delete});

    // registerHandler returns HttpAppFramework&, so calls chain.
    app()
        .registerHandler("/a",
                         [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
                             callback(HttpResponse::newHttpResponse());
                         },
                         {Get})
        .registerHandler("/b",
                         [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
                             callback(HttpResponse::newHttpResponse());
                         },
                         {Get});

    auto &fw = drogon::app();
    fw.registerHandler("/settings",
                       [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
                           callback(HttpResponse::newHttpResponse());
                       },
                       {Put});

    drogon::HttpAppFramework::instance().registerHandler(
        "/login",
        [](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
            callback(HttpResponse::newHttpResponse());
        },
        {Post, "LoginFilter"});

    registerAdminRoutes(app());

    // Runtime mapping of controller classes by *string* class name (same effect as PATH_ADD / WS_PATH_ADD).
    app().registerHttpSimpleController("/userinfo", "UserInfoCtrl", {Get, Post});
    app().registerWebSocketController("/ws/notify", "NotifyWs");                       // [WEBSOCKET]
    app().registerWebSocketControllerRegex("/ws/room/[a-z]+", "NotifyWs", {Get});      // [WEBSOCKET]

    // HttpController<T, false> is not auto-created; its METHOD_LIST routes activate only here.
    app().registerController(std::make_shared<api::v1::Reports>("reports-db"));

    // [STATIC] static files
    app().setDocumentRoot("./public");
    app().setHomePage("index.html");
    app().addALocation("/assets", "", "/var/www/assets", false, true, true, {"CacheHeaders"});

    app().setDefaultHandler([](const HttpRequestPtr &, std::function<void(const HttpResponsePtr &)> &&callback) {
        callback(HttpResponse::newNotFoundResponse());
    });

    app().addListener("0.0.0.0", 8080).run();
    return 0;
}
