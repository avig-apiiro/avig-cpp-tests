// libhttpserver 2.0.1 - handler classes declared in a header, registered from other translation units.
//
// Expected endpoints: none registered in this file. The classes below become endpoints only where
// main_v2.cpp / api_routes.cpp pass them to on_* / register_path / register_prefix:
//   user_controller::get_user, user_controller::create_user   (plain class, member functions bound in main_v2.cpp)
//   orders_resource::render_get / render_post / render_delete (http_resource subclass, registered in api_routes.cpp)
//   v1_api_fallback::render                                   (http_resource subclass, registered as prefix in api_routes.cpp)

#pragma once

#include <string>

#include <httpserver.hpp>

class user_controller {
 public:
    httpserver::http_response get_user(const httpserver::http_request& req) {
        return httpserver::http_response::string("user " + std::string(req.get_arg("id")));
    }
    httpserver::http_response create_user(const httpserver::http_request&) {
        return httpserver::http_response::string("created").with_status(201);
    }
};

class orders_resource : public httpserver::http_resource {
 public:
    httpserver::http_response render_get(const httpserver::http_request& req) override;
    httpserver::http_response render_post(const httpserver::http_request& req) override;
    httpserver::http_response render_delete(const httpserver::http_request& req) override;
};

class v1_api_fallback : public httpserver::http_resource {
 public:
    httpserver::http_response render(const httpserver::http_request&) override {
        return httpserver::http_response::string("gone").with_status(410);
    }
};

void register_api_routes(httpserver::webserver& ws);
