// Seastar httpd example (seastar-25.05.0 / master as of 2026-12) - shared declarations.
//
// Expected endpoints declared in this file: none (handler classes + registration helpers only).
// item_handler is a class-based handler (derives seastar::httpd::handler_base, overrides handle());
// it is instantiated with `new item_handler(...)` in manual_routes.cc and generated_routes.cc.
#pragma once

#include <seastar/http/httpd.hh>
#include <seastar/http/handlers.hh>
#include <seastar/http/function_handlers.hh>
#include <seastar/json/json_elements.hh>

namespace demo {

class inventory_service {
public:
    seastar::sstring describe(const seastar::http::request& req) const;
    seastar::future<seastar::json::json_return_type> fetch(seastar::sstring id);
    seastar::sstring remove(const seastar::sstring& id);
};

// Class-based handler: one class == one handler; the route is bound where an instance is passed to
// routes::put / routes::add / match_rule / path_description::set.
class item_handler : public seastar::httpd::handler_base {
    inventory_service& _svc;
public:
    explicit item_handler(inventory_service& svc) : _svc(svc) {}

    seastar::future<std::unique_ptr<seastar::http::reply>> handle(const seastar::sstring& path,
            std::unique_ptr<seastar::http::request> req, std::unique_ptr<seastar::http::reply> rep) override {
        rep->write_body("txt", _svc.remove(req->get_path_param("id")));
        return seastar::make_ready_future<std::unique_ptr<seastar::http::reply>>(std::move(rep));
    }
};

// Registration helpers taking the router by reference (cross-file pattern): defined in other .cc files,
// called from main.cc via http_server_control::set_routes(...).
void register_manual_routes(seastar::httpd::routes& r, inventory_service& svc);
void register_generated_routes(seastar::httpd::routes& r, inventory_service& svc);
void unregister_generated_routes(seastar::httpd::routes& r);

} // namespace demo
