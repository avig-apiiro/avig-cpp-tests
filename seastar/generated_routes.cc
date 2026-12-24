// Seastar httpd example (seastar-25.05.0 / master as of 2026-12) - swagger-generated path_description
// routes (json2code), plus hand-built path_description objects and aliases.
//
// The path and method of every <ns>::<nickname>.set(...) call below live in api-doc/items.json
// (swagger 1.2) and api-doc/metrics.json (swagger 2.0 snippet), NOT in this file. The generated header
// "api-doc/items.json.hh" defines namespace seastar::httpd::items_json with one
// `const path_description <nickname>` per operation.
//
// Expected endpoints (METHOD path -> handler):
//   GET     /items                     -> lambda (const_req) -> json          [items_json::list_items.set]
//   POST    /items                     -> create_item_handler (free function) [items_json::create_item.set]
//   GET     /items/{id}                -> lambda (unique_ptr<request>) -> future<json> [items_json::get_item.set]
//   DELETE  /items/{id}                -> item_handler::handle (class)        [items_json::delete_item.set]
//   GET     /items/{id}/tags           -> inventory_service::describe via lambda [ij::get_item_tags.set, ns alias]
//   GET     /items_files/{path...}     -> lambda (path = rest of URL)         [ij::get_item_file.set]
//   GET     /items/legacy/{id}         -> same handler as GET /items/{id}     [routes::add_alias]
//   GET     /v2/metrics-config         -> lambda                              [metrics_json::get_metrics_config.set]
//   POST    /v2/metrics-config         -> lambda                              [metrics_json::set_metrics_config.set]
//   GET     /v2/metrics-config/{name}  -> lambda                              [metrics_json::get_metrics_config_value.set]
//   GET     /download/{path...}        -> lambda                              [hand-built path_description, initializer_list ctor]
//   PUT     /settings/{group}/{key}    -> lambda                              [hand-built path_description, vector<pair> ctor]
//   POST    /settings/{group}/reset    -> lambda                              [path_description + pushparam/push_static_path_part]
//   GET     /settings                  -> lambda                              [path_description with no params -> routes::put]
//   (unregister_generated_routes() calls .unset(r): removal, not endpoints)

#include "inventory.hh"
#include "api-doc/items.json.hh"
#include "api-doc/metrics.json.hh"

#include <seastar/http/json_path.hh>
#include <seastar/http/function_handlers.hh>
#include <seastar/http/routes.hh>
#include <seastar/json/json_elements.hh>

namespace demo {

using namespace seastar;
using namespace seastar::httpd;

namespace ij = httpd::items_json;

static json::json_return_type create_item_handler(const_req req) {
    items_json::item it;
    it.name = req.get_query_param("name");
    return it;
}

// Hand-built path_description objects (same type json2code emits). Path in ctor arg 1, method arg 2,
// nickname arg 3, path parameters arg 4, mandatory query params arg 5.
static const path_description download("/download", GET, "download",
        {{"path", path_description::url_component_type::PARAM_UNTIL_END_OF_PATH}}, {});

static const path_description put_setting("/settings", PUT, "put_setting",
        std::vector<std::pair<sstring, bool>>{{"group", false}, {"key", false}}, {"value"});

static path_description reset_settings("/settings", POST, "reset_settings",
        std::vector<std::pair<sstring, bool>>{}, {});

static const path_description list_settings("/settings", GET, "list_settings",
        std::vector<std::pair<sstring, bool>>{}, {});

void register_generated_routes(routes& r, inventory_service& svc) {
    // path_description::set(routes&, const json_request_function&)
    items_json::list_items.set(r, [] (const_req req) {
        std::vector<items_json::item> res;
        return json::json_return_type(res);
    });

    // Free function referenced by name.
    httpd::items_json::create_item.set(r, create_item_handler);

    // path_description::set(routes&, const future_json_function&)
    items_json::get_item.set(r, [&svc] (std::unique_ptr<http::request> req) {
        return svc.fetch(req->get_path_param("id"));
    });

    // path_description::set(routes&, handler_base*)
    seastar::httpd::items_json::delete_item.set(r, new item_handler(svc));

    // Through a namespace alias (the dominant ScyllaDB style: `namespace ss = httpd::storage_service_json;`).
    ij::get_item_tags.set(r, [&svc] (const_req req) {
        return json::json_return_type(svc.describe(req));
    });
    ij::get_item_file.set(r, [] (const_req req) {
        return json::json_return_type(req.get_path_param("path"));
    });

    // Alias: re-registers the handler found for the first description under the second description.
    r.add_alias(ij::get_item, ij::legacy_get_item);

    // Swagger 2.0 snippet file -> namespace metrics_json; path keys already contain "/v2".
    metrics_json::get_metrics_config.set(r, [] (const_req) {
        return json::json_return_type("{}");
    });
    metrics_json::set_metrics_config.set(r, [] (std::unique_ptr<http::request> req) {
        return make_ready_future<json::json_return_type>(json::json_void());
    });
    metrics_json::get_metrics_config_value.set(r, [] (const_req req) {
        return json::json_return_type(req.get_path_param("name"));
    });

    // Hand-built descriptions.
    download.set(r, [] (const_req req) {
        return json::json_return_type(req.get_path_param("path"));
    });
    put_setting.set(r, [] (const_req req) {
        return json::json_return_type(req.get_path_param("group") + "/" + req.get_path_param("key"));
    });
    reset_settings.pushparam("group")->push_static_path_part("/reset");
    reset_settings.set(r, [] (const_req req) {
        return json::json_return_type("reset");
    });
    list_settings.set(r, [] (const_req) {
        return json::json_return_type("[]");
    });
}

void unregister_generated_routes(routes& r) {
    items_json::list_items.unset(r);
    items_json::create_item.unset(r);
    items_json::get_item.unset(r);
    items_json::delete_item.unset(r);
    ij::get_item_tags.unset(r);
    ij::get_item_file.unset(r);
    metrics_json::get_metrics_config.unset(r);
    metrics_json::set_metrics_config.unset(r);
    metrics_json::get_metrics_config_value.unset(r);
}

} // namespace demo
