// CppCMS 2.0.3 - cross-file registration: constructor bodies defined out of line, a helper that takes the
// url_dispatcher by reference, a helper that attaches the app to a parent, and a raw dispatcher().mount(...).
// api_v1 is attached by mount_api() (called from shop_app in shop.cpp) at "/api/v1((/.*)?)", group 1,
// and shop_app is mounted at SCRIPT_NAME "/shop" (main.cpp + config.js).
//
// Expected endpoints (this file):
//   GET    /shop/api/v1/items                       -> api_v1::list_items     (registered by register_item_routes)
//   GET    /shop/api/v1/items/(\d+)                 -> api_v1::get_item       (group 1 -> int)
//   POST   /shop/api/v1/items                       -> api_v1::create_item
//   PUT    /shop/api/v1/items/(\d+)                 -> api_v1::replace_item
//   DELETE /shop/api/v1/items/(\d+)                 -> api_v1::delete_item
//   GET    /shop/api/v1/stats/(\w+)\.(json|csv)     -> api_v1::stats          (groups 1,2 -> std::string)
//   POST   /shop/api/v1/internal/reindex            -> internal_app::reindex  (add(app) + dispatcher().mount)

#include "api.h"

#include <cppcms/http_response.h>
#include <cppcms/url_dispatcher.h>
#include <cppcms/url_mapper.h>

namespace shop {

namespace {

void register_item_routes(cppcms::url_dispatcher &d, api_v1 *self)
{
    d.map("GET", "/items", &api_v1::list_items, self);
    d.map("GET", "/items/(\\d+)", &api_v1::get_item, self, 1);
    d.map("POST", "/items", &api_v1::create_item, self);
    d.map("PUT", "/items/(\\d+)", &api_v1::replace_item, self, 1);
    d.map("DELETE", "/items/(\\d+)", &api_v1::delete_item, self, 1);
}

} // anonymous

internal_app::internal_app(cppcms::service &srv) : cppcms::application(srv)
{
    dispatcher().map("POST", "/reindex", &internal_app::reindex, this);
}

void internal_app::reindex()
{
    response().out() << "reindexing";
}

api_v1::api_v1(cppcms::service &srv) :
    cppcms::application(srv),
    internal_(srv)
{
    register_item_routes(dispatcher(), this);
    dispatcher().map("GET", "/stats/(\\w+)\\.(json|csv)", &api_v1::stats, this, 1, 2);

    // add(app) only registers the child; dispatcher().mount(regex, app, group) routes to it.
    add(internal_);
    dispatcher().mount("/internal((/.*)?)", internal_, 1);
}

void api_v1::list_items()
{
    response().out() << "[]";
}

void api_v1::get_item(int id)
{
    response().out() << "{\"id\":" << id << "}";
}

void api_v1::create_item()
{
    response().status(201);
}

void api_v1::replace_item(int id)
{
    response().out() << "{\"id\":" << id << "}";
}

void api_v1::delete_item(int id)
{
    response().status(204);
}

void api_v1::stats(std::string section, std::string format)
{
    response().out() << section << "." << format;
}

void mount_api(cppcms::application &parent)
{
    parent.attach(new api_v1(parent.service()), "api", "/api/v1{1}", "/api/v1((/.*)?)", 1);
}

} // shop
