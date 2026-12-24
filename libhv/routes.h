// libhv v1.3.4. Declarations for the cross-file registration helpers used by main.cpp.
// No endpoints are registered in this file; see routes.cpp. Handler signatures here are what a resolver must match against:
//   UserController::list    (const HttpContextPtr&)                -> http_ctx_handler
//   UserController::get     (HttpRequest*, HttpResponse*)          -> http_sync_handler
//   UserController::create  (const HttpContextPtr&)                -> http_ctx_handler
//   UserController::remove  static (const HttpContextPtr&)         -> http_ctx_handler (plain function pointer)
#pragma once

#include <string>

#include "hv/HttpService.h"

class UserController {
public:
    void Register(hv::HttpService& router);

    int list(const HttpContextPtr& ctx);
    int get(HttpRequest* req, HttpResponse* resp);
    int create(const HttpContextPtr& ctx);
    static int remove(const HttpContextPtr& ctx);
};

void RegisterUserRoutes(hv::HttpService& router);
void RegisterOrderRoutes(hv::HttpService* router, const std::string& prefix);
