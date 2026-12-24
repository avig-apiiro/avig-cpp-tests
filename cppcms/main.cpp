// CppCMS 2.0.3 (artyom-beilis/cppcms, tag v2.0.3) - top-level mounting with applications_pool().mount(...)
//
// Full path = SCRIPT_NAME (config.js http.script_names / http.script, enforced by mount_point script regex)
//           + PATH_INFO part (mount_point path regex; its `group` is what the app's dispatcher sees)
//           + app dispatcher regex.  "ANY" = no method restriction (assign(), or map() without method).
//
// Expected endpoints (this file):
//   ANY    /shop/...                 -> shop::shop_app (see shop.cpp / api.cpp)
//   POST   /rpc                      -> shop::calc_rpc (JSON-RPC 2.0 over POST; methods "sum", "notify" bound by name)
//   GET    /rpc                      -> shop::calc_rpc SMD description (only when smd(...) is set)
//   ANY    /admin/panel              -> admin_app::dashboard
//   GET    /admin/panel/users        -> admin_app::users
//   DELETE /admin/panel/users/(\d+)  -> admin_app::delete_user      (path param = regex group 1)
//   ANY    /feed/poll/(\d+)          -> live_feed::poll   (asynchronous application, long-poll/comet; NOT websocket)
//   POST   /feed/publish             -> live_feed::publish
//   STATIC /*, /media/*              -> file_server from config.js (not in code)
// CppCMS has no WebSocket support.

#include <cppcms/application.h>
#include <cppcms/applications_pool.h>
#include <cppcms/mount_point.h>
#include <cppcms/service.h>
#include <cppcms/http_context.h>
#include <cppcms/http_request.h>
#include <cppcms/http_response.h>
#include <cppcms/url_dispatcher.h>
#include <cppcms/url_mapper.h>
#include <cppcms/rpc_json.h>
#include <booster/intrusive_ptr.h>
#include <iostream>

#include "api.h"

// shop.cpp provides the factory so main.cpp does not need the full class definition.
booster::shared_ptr<cppcms::application_specific_pool> make_shop_pool();

namespace shop {

// JSON-RPC: one URL (its mount point), RPC method names are bound with bind("name", json_method(&C::m, this)).
class calc_rpc : public cppcms::rpc::json_rpc_server {
public:
    calc_rpc(cppcms::service &srv) : cppcms::rpc::json_rpc_server(srv)
    {
        bind("sum", cppcms::rpc::json_method(&calc_rpc::sum, this), method_role);
        bind("notify", cppcms::rpc::json_method(&calc_rpc::notify, this), notification_role);
    }
    void sum(int x, int y)
    {
        return_result(x + y);
    }
    void notify(std::string msg)
    {
        std::cout << msg << std::endl;
    }
};

} // shop

class admin_app : public cppcms::application {
public:
    admin_app(cppcms::service &srv) : cppcms::application(srv)
    {
        dispatcher().assign("", &admin_app::dashboard, this);
        dispatcher().map("GET", "/users", &admin_app::users, this);
        dispatcher().map("DELETE", "/users/(\\d+)", &admin_app::delete_user, this, 1);
        mapper().root("/admin/panel");
    }
    void dashboard()
    {
        response().out() << "dashboard";
    }
    void users()
    {
        response().out() << "users";
    }
    void delete_user(int id)
    {
        response().out() << "deleted " << id;
    }
};

// Asynchronous (event-loop) application: a single long-lived instance mounted via intrusive_ptr.
class live_feed : public cppcms::application {
public:
    live_feed(cppcms::service &srv) : cppcms::application(srv)
    {
        dispatcher().assign("/poll/(\\d+)", &live_feed::poll, this, 1);
        dispatcher().map("POST", "/publish", &live_feed::publish, this);
    }
    void poll(std::string since)
    {
        response().out() << "since " << since;
        release_context()->async_complete_response();
    }
    void publish()
    {
        response().out() << "ok";
        release_context()->async_complete_response();
    }
};

int main(int argc, char **argv)
{
    try {
        cppcms::service srv(argc, argv);

        // mount(pool, mount_point(script)): SCRIPT_NAME must match "/shop", PATH_INFO is dispatched.
        srv.applications_pool().mount(make_shop_pool(), cppcms::mount_point("/shop"));

        // create_pool<T>() (current API) + explicit flags.
        srv.applications_pool().mount(cppcms::create_pool<shop::calc_rpc>(),
                                      cppcms::mount_point("/rpc"),
                                      cppcms::app::synchronous);

        // applications_factory<T>() (deprecated but most common in the wild) +
        // mount_point(script, path_regex, group): only /admin/panel(/.*)? reaches admin_app, group 1 is dispatched.
        srv.applications_pool().mount(cppcms::applications_factory<admin_app>(),
                                      cppcms::mount_point("/admin", "/panel(/.*)?", 1));

        // Asynchronous application instance.
        booster::intrusive_ptr<live_feed> feed = new live_feed(srv);
        srv.applications_pool().mount(feed, cppcms::mount_point("/feed"));

        srv.run();
    }
    catch (std::exception const &e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
    return 0;
}
