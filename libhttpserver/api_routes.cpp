// libhttpserver 2.0.1 - registration helper taking the webserver by reference (called from main_v2.cpp),
// out-of-line render_* definitions, and a hand-rolled "version prefix" (the library has no route groups).
//
// Expected endpoints:
//   GET     /api/v2/orders/{order_id|[0-9]+}   -> orders_resource::render_get    (defined below, declared in api_controllers.hpp)
//   POST    /api/v2/orders/{order_id|[0-9]+}   -> orders_resource::render_post
//   DELETE  /api/v2/orders/{order_id|[0-9]+}   -> orders_resource::render_delete
//   ANY     /api/v1/*  (prefix)                -> v1_api_fallback::render
//   GET     /api/v2/status                     -> lambda
//   GET     /api/v2/version                    -> version_handler (std::function variable)

#include <functional>
#include <memory>
#include <string>

#include <httpserver.hpp>

#include "api_controllers.hpp"

using namespace httpserver;  // NOLINT

namespace {

const std::string kApiV2 = "/api/v2";

http_response status_json(const http_request&) {
    return http_response::string("{\"status\":\"up\"}").with_header("Content-Type", "application/json");
}

}  // namespace

http_response orders_resource::render_get(const http_request& req) {
    return http_response::string("order " + std::string(req.get_arg("order_id")));
}

http_response orders_resource::render_post(const http_request&) {
    return http_response::string("updated");
}

http_response orders_resource::render_delete(const http_request&) {
    return http_response::empty().with_status(204);
}

void register_api_routes(webserver& ws) {
    ws.register_path(kApiV2 + "/orders/{order_id|[0-9]+}", std::make_shared<orders_resource>());
    ws.register_prefix("/api/v1", std::make_unique<v1_api_fallback>());

    ws.on_get(kApiV2 + "/status", [](const http_request& req) {
        return status_json(req);
    });

    std::function<http_response(const http_request&)> version_handler = [](const http_request&) {
        return http_response::string("2.0.1");
    };
    ws.on_get(kApiV2 + "/version", version_handler);
}
