// Seastar httpd example (seastar-25.05.0 / master as of 2026-12) - server bootstrap.
//
// Expected endpoints registered in THIS file (METHOD path -> handler):
//   GET  /health                -> lambda (const_req) -> "ok"         [set_routes(lambda) + routes::add + url()]
//   GET  /version               -> version_handler::handle (class)    [set_routes(lambda) + routes::put]
//   GET  /api-doc               -> api_registry::handle (swagger 1.2 index)   [api_registry_builder::set_api_doc] (implicit)
//   GET  /api-doc/items         -> file_handler serving ./api-doc/items.json  [api_registry_builder::register_function] (implicit)
//   GET  /v2                    -> api_registry_20::handle (swagger 2.0 doc)  [api_registry_builder20::set_api_doc] (implicit)
//   GET  /metrics  (port 9180)  -> prometheus metrics_handler          [prometheus::start] (implicit, library-defined)
//   GET  /internal/stats (port 10001) -> lambda                       [plain http_server: server._routes.put]
//   WEBSOCKET (any path, subprotocol "chat", port 10002) -> lambda    [experimental::websocket::server::register_handler]
// Plus, via helper functions defined in other files and handed to set_routes():
//   demo::register_manual_routes     (manual_routes.cc)
//   demo::register_generated_routes  (generated_routes.cc)
// There is no route prefix / group / mount concept: every path above is the full path.

#include "inventory.hh"

#include <seastar/core/app-template.hh>
#include <seastar/core/thread.hh>
#include <seastar/core/prometheus.hh>
#include <seastar/http/httpd.hh>
#include <seastar/http/handlers.hh>
#include <seastar/http/function_handlers.hh>
#include <seastar/http/api_docs.hh>
#include <seastar/net/inet_address.hh>
#include <seastar/websocket/server.hh>
#include <seastar/util/defer.hh>

using namespace seastar;
using namespace seastar::httpd;

namespace {

class version_handler : public handler_base {
public:
    future<std::unique_ptr<http::reply>> handle(const sstring& path,
            std::unique_ptr<http::request> req, std::unique_ptr<http::reply> rep) override {
        rep->write_body("txt", sstring("1.0.0"));
        return make_ready_future<std::unique_ptr<http::reply>>(std::move(rep));
    }
};

} // namespace

int main(int ac, char** av) {
    app_template app;
    return app.run(ac, av, [&] {
        return seastar::async([&] {
            demo::inventory_service svc;

            // 1. Sharded server: http_server_control::set_routes(std::function<void(routes&)>) runs the
            //    callback on every shard's http_server::_routes.
            http_server_control server;
            server.start("inventory").get();
            auto stop_server = defer([&] () noexcept { server.stop().get(); });

            server.set_routes([] (routes& r) {
                r.add(GET, url("/health"), new function_handler([] (const_req) {
                    return sstring("ok");
                }, "txt"));
                r.put(GET, "/version", new version_handler());
            }).get();

            // Helper functions defined in other translation units, bound to the router here.
            server.set_routes([&svc] (routes& r) { demo::register_manual_routes(r, svc); }).get();
            server.set_routes(std::bind(demo::register_generated_routes, std::placeholders::_1, std::ref(svc))).get();

            // Swagger documentation endpoints (registered implicitly by the library).
            auto rb = make_shared<api_registry_builder>("api-doc/");            // base path "/api-doc"
            auto rb20 = make_shared<api_registry_builder20>("api-doc/", "/v2"); // base path "/v2"
            server.set_routes([rb, rb20] (routes& r) {
                rb->set_api_doc(r);                                      // GET /api-doc
                rb->register_function(r, "items", "The inventory API"); // GET /api-doc/items
                rb20->set_api_doc(r);                                    // GET /v2
                rb20->register_api_file(r, "metrics");                   // doc fragment only, no new route
            }).get();

            server.listen(socket_address{net::inet_address{}, 10000}).get();

            // 2. Prometheus: library-registered GET /metrics on its own http_server_control.
            http_server_control prom;
            prom.start("prometheus").get();
            auto stop_prom = defer([&] () noexcept { prom.stop().get(); });
            prometheus::config pctx;
            prometheus::start(prom, pctx).get();
            prom.listen(socket_address{net::inet_address{}, 9180}).get();

            // 3. Non-sharded http_server: the public member `_routes` is used directly.
            http_server internal("internal");
            internal._routes.put(operation_type::GET, "/internal/stats", new function_handler([] (const_req) {
                return sstring("{}");
            }, "json"));
            internal.listen(socket_address{net::inet_address{}, 10001}).get();
            auto stop_internal = defer([&] () noexcept { internal.stop().get(); });

            // 4. WEBSOCKET: a separate server; handlers are keyed by Sec-WebSocket-Protocol subprotocol
            //    name, NOT by URL path ("" = default handler). Any request path is accepted.
            experimental::websocket::server ws;
            ws.register_handler("chat", [] (input_stream<char>& in, output_stream<char>& out) {
                return in.read().then([&out] (temporary_buffer<char> buf) {
                    return out.write(std::move(buf)).then([&out] { return out.flush(); });
                });
            });
            ws.listen(socket_address{net::inet_address{}, 10002});
            auto stop_ws = defer([&] () noexcept { ws.stop().get(); });

            std::cout << "inventory httpd listening on 10000\n";
        });
    });
}
