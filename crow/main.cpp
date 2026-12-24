// Crow (CrowCpp/Crow) v1.3.5 - app-level route registration forms.
//
// Expected endpoints (path params are positional typed tags; there are no named params):
//   GET           /                                   -> lambda (index)                          [CROW_ROUTE, default method]
//   GET           /about                              -> lambda, rule named "about" via .name()
//   GET           /hello/<string>                     -> lambda (named overload: rule("hello", f))
//   GET           /health                             -> health (free function)
//   POST          /echo                               -> lambda ("POST"_method literal)
//   GET,PATCH     /items/<int>                        -> lambda (two methods, literal form)
//   PUT,DELETE    /items/<int>/<uint>                 -> lambda (crow::HTTPMethod::Put / ::Delete)
//   POST          /legacy/upload                      -> lambda (crow::HTTPMethod::POST, uppercase alias)
//   GET           /files/<path>                       -> lambda (<path> = greedy wildcard, rest of URL)
//   GET           /math/<double>/<float>              -> lambda (<float> is an alias of <double>)
//   GET           /tags/<str>                         -> lambda (<str> is an alias of <string>)
//   POST          /admin/secret                       -> lambda, local middleware AdminGuard
//   GET           /dyn/<int>                          -> lambda [route_dynamic, runtime string]
//   GET           /dyn/plain                          -> lambda [route_dynamic with a variable path]
//   DELETE        /stored/<int>                       -> lambda (rule stored in a reference, handler attached later)
//   GET           /favicon.ico                        -> [STATIC FILE] "assets/favicon.png" (CROW_STATIC_FILE)
//   GET           /home                               -> [STATIC FILE] "assets/home.html" (app.static_file)
//   GET           /robots.txt                         -> lambda (app.route_static + handler)
//   WEBSOCKET     /ws                                 -> [WEBSOCKET] onopen/onmessage/onclose lambdas (CROW_WEBSOCKET_ROUTE)
//   WEBSOCKET     /ws/raw                             -> [WEBSOCKET] (CROW_ROUTE(...).websocket(&app))
//   ANY (unmatched) <catchall>                        -> lambda (CROW_CATCHALL_ROUTE; 404/405 fallback, not an endpoint)
//   GET           /static/<path>                      -> [STATIC DIR, IMPLICIT] added by app.run() unless CROW_DISABLE_STATIC_DIR
//   + routes registered by user_controller.cpp and api_blueprints.cpp (see those files; declared in app.hpp)
//
// Every GET route also answers HEAD automatically; OPTIONS is answered automatically for every route.

#include "crow.h"   // alternatives: <crow.h>, "crow_all.h" (amalgamated), <crow/app.h>

#include "app.hpp"         // AppT, middlewares, UserController, register_api_blueprints

#include <string>

std::string health()
{
    return "ok";
}

int main()
{
    AppT app;

    // 1. Default method is GET.
    CROW_ROUTE(app, "/")
    ([] {
        return "index";
    });

    // 2. Rule name via .name(); still GET.
    CROW_ROUTE(app, "/about")
      .name("about")([]() {
          return "about";
      });

    // 3. Named overload of the rule's operator(): rule(name, handler).
    CROW_ROUTE(app, "/hello/<string>")
    ("hello", [](const std::string& who) {
        return "hello " + who;
    });

    // 4. Free function as handler (works with CROW_ROUTE/TaggedRule).
    CROW_ROUTE(app, "/health")(health);

    // 5. Method via user-defined literal.
    CROW_ROUTE(app, "/echo")
      .methods("POST"_method)([](const crow::request& req) {
          return crow::response{req.body};
      });

    // 6. Several methods, literal form; one <int> -> handler takes an int.
    CROW_ROUTE(app, "/items/<int>")
      .methods("GET"_method, "PATCH"_method)([](const crow::request& req, int id) {
          return crow::response(req.method == crow::HTTPMethod::Patch ? 204 : 200, std::to_string(id));
      });

    // 7. Several methods, enum form (CamelCase names).
    CROW_ROUTE(app, "/items/<int>/<uint>")
      .methods(crow::HTTPMethod::Put, crow::HTTPMethod::Delete)([](crow::response& res, int id, unsigned int rev) {
          res.write(std::to_string(id) + "@" + std::to_string(rev));
          res.end();
      });

    // 8. Enum form, UPPERCASE alias (only exists when the DELETE macro is not defined, e.g. not with <windows.h>).
    CROW_ROUTE(app, "/legacy/upload")
      .methods(crow::HTTPMethod::POST)([](const crow::request& req) {
          crow::multipart::message_view msg(req);
          return crow::response(201);
      });

    // 9. <path> matches the remainder of the URL including slashes (the only wildcard; there is no regex routing).
    CROW_ROUTE(app, "/files/<path>")
    ([](const crow::request&, crow::response& res, std::string rel) {
        res.set_static_file_info("public/" + rel);
        res.end();
    });

    // 10. Alias tags.
    CROW_ROUTE(app, "/math/<double>/<float>")
    ([](double a, double b) {
        return std::to_string(a * b);
    });

    CROW_ROUTE(app, "/tags/<str>")
    ([](std::string tag) {
        return tag;
    });

    // 11. Per-route (local) middleware; macro used as a member call on the rule.
    CROW_ROUTE(app, "/admin/secret")
      .methods(crow::HTTPMethod::Post)
      .CROW_MIDDLEWARES(app, AdminGuard)([]() {
          return "secret";
      });

    // 12. Runtime-evaluated route (no compile-time tag); path may be any std::string expression.
    app.route_dynamic("/dyn/<int>")([](int n) {
        return std::to_string(n);
    });

    const std::string dynamicPath = "/dyn/plain";
    app.route_dynamic(dynamicPath)([] {
        return "plain";
    });

    // 13. Rule kept in a reference; methods and handler attached in separate statements.
    auto& storedRule = CROW_ROUTE(app, "/stored/<int>");
    storedRule.methods(crow::HTTPMethod::Delete);
    storedRule([](int id) {
        return crow::response(204, std::to_string(id));
    });

    // 14. Static files. [STATIC FILE]
    CROW_STATIC_FILE(app, "/favicon.ico", "assets/favicon.png");
    app.static_file("/home", "assets/home.html");
    app.route_static("/robots.txt")([](crow::response& res) {
        res.set_static_file_info("assets/robots.txt");
        res.end();
    });
    app.static_directory("public_static/"); // changes the directory behind the implicit GET /static/<path>

    // 15. WebSockets. [WEBSOCKET]
    CROW_WEBSOCKET_ROUTE(app, "/ws")
      .onaccept([](const crow::request& /*req*/, void** /*userData*/) {
          return true;
      })
      .onopen([](crow::websocket::connection& conn) {
          conn.send_text("hi");
      })
      .onmessage([](crow::websocket::connection& conn, const std::string& data, bool isBinary) {
          if (isBinary)
          {
              conn.send_binary(data);
          }
          else
          {
              conn.send_text(data);
          }
      })
      .onclose([](crow::websocket::connection& /*conn*/, const std::string& /*reason*/, uint16_t /*code*/) {});

    CROW_ROUTE(app, "/ws/raw")
      .websocket(&app)
      .onmessage([](crow::websocket::connection& conn, const std::string& data, bool) {
          conn.send_text(data);
      });

    // 16. Catch-all for unmatched URL / method (not an endpoint).
    CROW_CATCHALL_ROUTE(app)
    ([](crow::response& res) {
        res.body = res.code == 405 ? "bad method" : "not found";
        res.end();
    });

    // 17. Cross-file registration.
    UserController users(app);
    users.register_routes();

    crow::Blueprint api("api");
    register_api_blueprints(app, api);

    app.port(18080).multithreaded().run();
}
