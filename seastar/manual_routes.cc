// Seastar httpd example (seastar-25.05.0 / master as of 2026-12) - every hand-written route form.
//
// Path-parameter syntax: there is NO "{id}" / ":id" in hand-written paths. Parameters only come from
// url("/x").remainder("name"), match_rule::add_param("name") and path_description params.
// A plain path string is always matched literally (exact match in put(), segment-prefix in url()).
//
// Expected endpoints (METHOD path -> handler):
//   GET     /admin                       -> lambda (const_req) returning json      [routes::put, exact]
//   POST    /admin/items                 -> lambda (unique_ptr<request>, unique_ptr<reply>) [routes::put]
//   GET     /admin/items/count           -> lambda (const_req) -> sstring, "txt"   [routes::add + url()]
//   GET     /admin/echo                  -> lambda (const_req, http::reply&), "html" [routes::add + url()]
//   GET     /admin/describe              -> inventory_service::describe (via std::bind) [routes::put]
//   GET     /admin/describe2             -> inventory_service::describe (via capturing lambda) [routes::put]
//   DELETE  /admin/items                 -> item_handler::handle (class handler)   [routes::put]
//   GET     /admin/static/{path...}      -> directory_handler("/var/www")  STATIC FILE MOUNT [url().remainder]
//   GET     /favicon.ico                 -> file_handler("/var/www/favicon.ico") STATIC FILE   [routes::put]
//   PUT     /admin/items/{id}            -> item_handler::handle                   [match_rule + routes::add(rule, PUT)]
//   GET     /admin/items/{id}/tags/{tag} -> lambda                                 [match_rule + routes::add(rule) default GET]
//   PATCH   /admin/items/{id}            -> item_handler::handle                   [match_rule + routes::add_cookie]
//   OPTIONS /admin/items                 -> lambda                                 [routes::put with str2type("OPTIONS")]
//   HEAD    /admin/ping                  -> lambda                                 [routes::put, method in a variable]
//   GET     /admin/status                -> lambda                                 [handler_registration RAII, default GET]
//   POST    /admin/jobs                  -> lambda                                 [handler_registration RAII, explicit POST]
//   GET     /admin/jobs/{id}             -> lambda                                 [rule_registration RAII, default GET]
//   *       *  (any method, any path not otherwise matched) -> not_found_handler   [routes::add_default_handler]
//   GET     /admin/legacy                -> lambda  (registered, then removed with routes::drop)

#include "inventory.hh"

#include <seastar/http/httpd.hh>
#include <seastar/http/routes.hh>
#include <seastar/http/matchrules.hh>
#include <seastar/http/handlers.hh>
#include <seastar/http/function_handlers.hh>
#include <seastar/http/file_handler.hh>
#include <seastar/http/common.hh>
#include <functional>

using namespace seastar;
using namespace seastar::httpd;

namespace demo {

namespace {

class not_found_handler : public handler_base {
public:
    future<std::unique_ptr<http::reply>> handle(const sstring& path,
            std::unique_ptr<http::request> req, std::unique_ptr<http::reply> rep) override {
        rep->set_status(http::reply::status_type::not_found);
        rep->write_body("txt", sstring("nothing here"));
        return make_ready_future<std::unique_ptr<http::reply>>(std::move(rep));
    }
};

// Long-lived component that owns RAII registrations: the route lives as long as this object.
class jobs_component {
    function_handler _status{[] (const_req) { return sstring("ok"); }, "txt"};
    function_handler _create{[] (const_req) { return sstring("created"); }, "txt"};
    match_rule _get_rule{new function_handler([] (const_req req) { return req.get_path_param("id"); }, "txt")};
    handler_registration _status_reg;
    handler_registration _create_reg;
    rule_registration _get_reg;
public:
    explicit jobs_component(routes& r)
        : _status_reg(r, _status, "/admin/status")                     // GET (default op)
        , _create_reg(r, _create, "/admin/jobs", operation_type::POST) // POST
        , _get_reg(r, _get_rule.add_str("/admin/jobs").add_param("id"))  // GET (default op)
    {}
};

} // namespace

void register_manual_routes(routes& r, inventory_service& svc) {
    // 1. routes::put(operation_type, const sstring& url, handler_base*) - exact match only.
    //    function_handler(json_request_function): lambda(const_req) returning something convertible to
    //    json::json_return_type; content type "json".
    r.put(GET, "/admin", new function_handler([] (const_req req) {
        return json::json_return_type("admin root");
    }));

    // future_handler_function + explicit content type string.
    r.put(operation_type::POST, "/admin/items", new function_handler(
            [&svc] (std::unique_ptr<http::request> req, std::unique_ptr<http::reply> rep) {
                rep->write_body("json", sstring("{\"created\":true}"));
                return make_ready_future<std::unique_ptr<http::reply>>(std::move(rep));
            }, "json"));

    // 2. routes::add(operation_type, const url&, handler_base*) - url("/x") matches "/x" exactly
    //    (string matcher requires end-of-path or '/' after it, and rule then requires end of path).
    r.add(operation_type::GET, url("/admin/items/count"), new function_handler([] (const_req req) {
        return sstring("3");
    }, "txt"));

    // handle_function: (const_req, http::reply&) -> sstring
    r.add(httpd::GET, url("/admin/echo"), new function_handler([] (const_req req, http::reply& rep) {
        return sstring("<p>") + req.get_query_param("msg") + "</p>";
    }, "html"));

    // Member function as handler: only reachable through std::bind or a capturing lambda.
    r.put(GET, "/admin/describe", new function_handler(
            std::bind(&inventory_service::describe, &svc, std::placeholders::_1), "txt"));
    r.put(GET, "/admin/describe2", new function_handler([&svc] (const_req req) {
        return svc.describe(req);
    }, "txt"));

    // Class-based handler instantiated inline.
    r.put(DELETE, "/admin/items", new item_handler(svc));

    // 3. STATIC FILE MOUNT: url(prefix).remainder(param) = prefix + "everything after" (may be empty).
    r.add(GET, url("/admin/static").remainder("path"), new directory_handler("/var/www"));
    // STATIC FILE: single file.
    r.put(GET, "/favicon.ico", new file_handler("/var/www/favicon.ico"));

    // 4. match_rule built by hand: add_str = literal segment(s), add_param = one segment parameter,
    //    add_param(name, true) = rest of path. routes::add(match_rule*, operation_type = GET).
    auto* put_rule = new match_rule(new item_handler(svc));
    put_rule->add_str("/admin/items").add_param("id");
    r.add(put_rule, PUT);

    auto* tag_rule = new match_rule(new function_handler([] (const_req req) {
        return req.get_path_param("id") + ":" + req.get_path_param("tag");
    }, "txt"));
    tag_rule->add_str("/admin/items").add_param("id").add_str("/tags").add_param("tag");
    r.add(tag_rule); // default operation_type = GET

    // routes::add_cookie(match_rule*, operation_type) - same as add() but returns a removal cookie.
    auto* patch_rule = new match_rule(new item_handler(svc));
    patch_rule->add_matcher(new str_matcher("/admin/items")).add_matcher(new param_matcher("id"));
    routes::rule_cookie patch_cookie = r.add_cookie(patch_rule, operation_type::PATCH);
    (void)patch_cookie;

    // 5. Method computed from a string or held in a variable.
    r.put(str2type("OPTIONS"), "/admin/items", new function_handler([] (const_req) {
        return sstring("GET, POST, DELETE");
    }, "txt"));
    operation_type ping_method = HEAD;
    sstring ping_path = "/admin/ping";
    r.put(ping_method, ping_path, new function_handler([] (const_req) { return sstring(); }, "txt"));

    // 6. RAII registrations (handler_registration / rule_registration).
    static jobs_component jobs(r);

    // 7. Catch-all for any method + path that matched nothing else.
    r.add_default_handler(new not_found_handler());

    // 8. Removal APIs: drop() for put()-routes, del_cookie() for rules. A route that is put and then
    //    dropped is not live; a static analyzer will normally still report it.
    r.put(GET, "/admin/legacy", new function_handler([] (const_req) { return sstring("old"); }, "txt"));
    delete r.drop(GET, "/admin/legacy");
}

} // namespace demo
