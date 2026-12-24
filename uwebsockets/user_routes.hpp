/*
 * uWebSockets v20.81.0 - routes registered by a helper that takes the app by reference (cross-file pattern).
 * The caller (main.cpp) passes prefix = "/users": registerUserRoutes(app, "/users");
 *
 * Expected endpoints (METHOD path -> handler), with prefix "/users" resolved from the call site:
 *   POST    /users          -> UserController::create   (member function, called from lambda)
 *   GET     /users          -> UserController::list
 *   GET     /users/:id      -> UserController::get
 *   DELETE  /users/:id      -> UserController::remove   (registered with .del)
 *
 * Without the call site, a single-file pass only sees: POST {prefix}, GET {prefix}, GET {prefix}/:id, DELETE {prefix}/:id.
 */
#pragma once

#include "App.h"

#include <memory>
#include <string>

/* "Class-based controller" is purely a user convention: uWS has no controller base class or macro. */
class UserController {
public:
    template <bool SSL>
    void create(uWS::HttpResponse<SSL> *res, uWS::HttpRequest * /*req*/) {
        res->writeStatus("201 Created")->end("{}");
    }

    template <bool SSL>
    void list(uWS::HttpResponse<SSL> *res, uWS::HttpRequest * /*req*/) {
        res->end("[]");
    }

    template <bool SSL>
    void get(uWS::HttpResponse<SSL> *res, uWS::HttpRequest *req) {
        res->end(std::string("{\"id\":\"") + std::string(req->getParameter("id")) + "\"}");
    }

    template <bool SSL>
    void remove(uWS::HttpResponse<SSL> *res, uWS::HttpRequest * /*req*/) {
        res->writeStatus("204 No Content")->end();
    }
};

/* Works for both uWS::App (TemplatedApp<false>) and uWS::SSLApp (TemplatedApp<true>). */
template <bool SSL>
void registerUserRoutes(uWS::TemplatedApp<SSL> &app, const std::string &prefix) {
    auto controller = std::make_shared<UserController>();

    app.post(prefix, [controller](auto *res, auto *req) {
        controller->create(res, req);
    });
    app.get(prefix, [controller](auto *res, auto *req) {
        controller->list(res, req);
    });
    app.get(prefix + "/:id", [controller](auto *res, auto *req) {
        controller->get(res, req);
    });
    app.del(prefix + "/:id", [controller](auto *res, auto *req) {
        controller->remove(res, req);
    });
}
