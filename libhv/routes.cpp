// libhv v1.3.4. Routes registered on a router passed in by reference/pointer from main.cpp (base_url "/api/v1" applied there).
// Relative paths below are what appears in this file; the final path = <service.base_url> + <relative path>.
//   GET     /users                 -> UserController::list    (lambda capturing this, forwarding to member)
//   GET     /users/:id             -> UserController::get     (std::bind of member-function pointer, wrapped in http_sync_handler)
//   POST    /users                 -> UserController::create  (std::bind of member-function pointer, wrapped in http_ctx_handler)
//   DELETE  /users/{id}            -> UserController::remove  (static member function pointer)
//   GET     <prefix>/orders            -> listOrders          (prefix is a runtime string; "/v2" at the only call site)
//   POST    <prefix>/orders/:id/cancel -> cancelOrder
// Full paths as wired in main.cpp: /api/v1/users, /api/v1/users/:id, /api/v1/users/{id}, /api/v1/v2/orders, /api/v1/v2/orders/:id/cancel

#include "routes.h"

#include <functional>

using namespace std::placeholders;

int UserController::list(const HttpContextPtr& ctx) {
    return ctx->send("[]");
}

int UserController::get(HttpRequest* req, HttpResponse* resp) {
    return resp->Json(hv::Json{{"id", req->GetParam("id")}});
}

int UserController::create(const HttpContextPtr& ctx) {
    return ctx->send(ctx->body(), APPLICATION_JSON);
}

int UserController::remove(const HttpContextPtr& ctx) {
    return 204;
}

void UserController::Register(hv::HttpService& router) {
    router.GET("/users", [this](const HttpContextPtr& ctx) {
        return list(ctx);
    });
    // Wrapping the bind expression in the concrete std::function type selects the http_handler constructor unambiguously.
    router.GET("/users/:id", http_sync_handler(std::bind(&UserController::get, this, _1, _2)));
    router.POST("/users", http_ctx_handler(std::bind(&UserController::create, this, _1)));
    router.Delete("/users/{id}", &UserController::remove);
}

static UserController g_userController;

void RegisterUserRoutes(hv::HttpService& router) {
    g_userController.Register(router);
}

static int listOrders(HttpRequest* req, HttpResponse* resp) {
    return resp->String("[]");
}

static int cancelOrder(const HttpContextPtr& ctx) {
    return ctx->send("cancelled " + ctx->param("id"));
}

// libhv has no group/sub-router API; prefixes are concatenated by hand.
void RegisterOrderRoutes(hv::HttpService* router, const std::string& prefix) {
    router->GET((prefix + "/orders").c_str(), listOrders);
    router->POST((prefix + "/orders/:id/cancel").c_str(), cancelOrder);
}
