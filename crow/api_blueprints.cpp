// Crow (CrowCpp/Crow) v1.3.5 - blueprints (Crow's only prefix / sub-router mechanism).
// Final path = "/" + <prefix chain joined by "/"> + <rule>. Prefixes are written WITHOUT slashes.
// The prefix is composed at registration time (register_blueprint), so the final path depends on
// which blueprint is registered into which, possibly across files: `api` comes from main.cpp.
//
// Expected endpoints (after main.cpp: crow::Blueprint api("api"); register_api_blueprints(app, api)):
//   GET     /api/ping                     -> lambda                               (CROW_BP_ROUTE on api)
//   GET     /api/v1/orders                -> list_orders (free function)          (nested: api <- v1)
//   POST    /api/v1/orders                -> lambda                               (.methods on a BP rule)
//   GET     /api/v1/orders/<int>          -> lambda
//   PATCH   /api/v1/orders/<int>/status   -> lambda (bp.new_rule_dynamic, the CROW_MSVC_WORKAROUND form)
//   GET     /api/v2/orders/<int>          -> lambda, local middleware AdminGuard on the whole blueprint
//   GET     /api/v1/admin/stats           -> lambda                               (3 levels: api <- v1 <- admin)
//   ANY     /api/v1/<unmatched>           -> lambda (CROW_BP_CATCHALL_ROUTE; fallback, not an endpoint)
//   GET     /api/static/<path>            -> [STATIC DIR, IMPLICIT] serves directory "api" (the 1-arg Blueprint ctor
//                                            defaults static and template dirs to the prefix); added by app.run() only
//                                            for blueprints registered directly on the app, so not for v1/v2/admin

#include "app.hpp"

#include <string>

namespace
{
crow::response list_orders()
{
    crow::json::wvalue body(crow::json::wvalue::list({1, 2, 3}));
    return crow::response{body};
}

void register_v1_routes(crow::Blueprint& v1)
{
    CROW_BP_ROUTE(v1, "/orders")(list_orders);

    CROW_BP_ROUTE(v1, "/orders")
      .methods(crow::HTTPMethod::Post)([](const crow::request& req) {
          return crow::response(201, req.body);
      });

    CROW_BP_ROUTE(v1, "/orders/<int>")
    ([](int id) {
        return std::to_string(id);
    });

    v1.new_rule_dynamic("/orders/<int>/status")
      .methods("PATCH"_method)([](const crow::request& req, int id) {
          return crow::response(200, std::to_string(id) + "=" + req.body);
      });

    CROW_BP_CATCHALL_ROUTE(v1)
    ([]() {
        return "no such v1 route";
    });
}
} // namespace

void register_api_blueprints(AppT& app, crow::Blueprint& api)
{
    // Blueprints must outlive app.run(): the router keeps raw pointers to them.
    static crow::Blueprint v1("v1");
    static crow::Blueprint v2("v2", "v2_static", "v2_templates");
    static crow::Blueprint admin("admin");

    CROW_BP_ROUTE(api, "/ping")
    ([] {
        return "pong";
    });

    register_v1_routes(v1);

    CROW_BP_ROUTE(admin, "/stats")
    ([] {
        return "stats";
    });

    // Blueprint-wide local middleware.
    v2.CROW_MIDDLEWARES(app, AdminGuard);
    CROW_BP_ROUTE(v2, "/orders/<int>")
    ([](int id) {
        return "v2:" + std::to_string(id);
    });

    // Nesting: admin under v1, v1 and v2 under api, api on the app.
    v1.register_blueprint(admin);
    api.register_blueprint(v1);
    api.register_blueprint(v2);
    app.register_blueprint(api);
}
