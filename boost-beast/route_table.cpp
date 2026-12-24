// Boost.Beast (Boost 1.93, BOOST_BEAST_VERSION 362) - hand-rolled route maps built by the application.
// None of these types come from Beast; names (router, add_route, routes_, on_get...) are project-specific.
//
// Expected endpoints (as a human reads them):
//   GET    /api/v2/status            -> status_handler          (std::map keyed by {verb, path}, initializer list)
//   POST   /api/v2/orders            -> order_controller::create (member function bound with std::bind)
//   GET    /api/v2/orders            -> order_controller::list   (lambda capturing `this` forwarding to a member)
//   DELETE /api/v2/orders/{id}       -> order_controller::remove (std::regex table, capture group = id)
//   GET    /api/v2/users             -> user_routes::list        (registration helper, prefix concatenated at runtime)
//   PUT    /api/v2/users/{id}        -> user_routes::update      (regex row added by the helper)
//   GET    /metrics                  -> metrics_handler          (operator[] assignment, verb from http::string_to_verb)
//   ANY    /debug                    -> debug_handler            (path-only map: no verb, so every method matches)

#include <boost/beast/http.hpp>
#include <functional>
#include <map>
#include <regex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace beast = boost::beast;
namespace http = beast::http;

using request_t = http::request<http::string_body>;
using response_t = http::response<http::string_body>;
using handler_fn = std::function<response_t(request_t const&, std::smatch const&)>;

response_t status_handler(request_t const&, std::smatch const&);
response_t metrics_handler(request_t const&, std::smatch const&);
response_t debug_handler(request_t const&, std::smatch const&);

// Shape A: std::map keyed by (verb, exact path), filled by an initializer list.
static std::map<std::pair<http::verb, std::string>, handler_fn> const exact_routes = {
    {{http::verb::get, "/api/v2/status"}, &status_handler},
};

// Shape B: a small router class with add/get helpers and regex rows.
class router
{
public:
    void add_route(http::verb method, std::string pattern, handler_fn fn)
    {
        regex_routes_.push_back({method, std::regex(pattern), std::move(fn)});
    }

    void on_get(std::string pattern, handler_fn fn) { add_route(http::verb::get, std::move(pattern), std::move(fn)); }
    void on_post(std::string pattern, handler_fn fn) { add_route(http::verb::post, std::move(pattern), std::move(fn)); }

    std::unordered_map<std::string, handler_fn> any_method_routes;

    response_t dispatch(request_t const& req) const
    {
        std::string const path(req.target().substr(0, req.target().find('?')));
        std::smatch none;

        auto exact = exact_routes.find({req.method(), path});
        if (exact != exact_routes.end())
        {
            return exact->second(req, none);
        }

        for (auto const& row : regex_routes_)
        {
            std::smatch m;
            if (row.method == req.method() && std::regex_match(path, m, row.pattern))
            {
                return row.fn(req, m);
            }
        }

        auto any = any_method_routes.find(path);
        if (any != any_method_routes.end())
        {
            return any->second(req, none);
        }

        response_t res{http::status::not_found, req.version()};
        res.prepare_payload();
        return res;
    }

private:
    struct regex_route
    {
        http::verb method;
        std::regex pattern;
        handler_fn fn;
    };
    std::vector<regex_route> regex_routes_;
};

// Shape C: class-based "controller" whose members are bound into the router.
class order_controller
{
public:
    response_t create(request_t const& req, std::smatch const&);
    response_t list(request_t const& req, std::smatch const&);
    response_t remove(request_t const& req, std::smatch const& m);

    void register_routes(router& r)
    {
        using namespace std::placeholders;
        r.on_post("/api/v2/orders", std::bind(&order_controller::create, this, _1, _2));
        r.on_get("/api/v2/orders", [this](request_t const& req, std::smatch const& m) { return list(req, m); });
        r.add_route(http::verb::delete_, R"(/api/v2/orders/(\d+))",
                    std::bind(&order_controller::remove, this, _1, _2));
    }
};

// Shape D: registration helper in another translation unit, prefix passed in and concatenated.
namespace user_routes
{
response_t list(request_t const& req, std::smatch const&);
response_t update(request_t const& req, std::smatch const& m);

void register_all(router& r, std::string const& prefix)
{
    r.on_get(prefix + "/users", &list);
    r.add_route(http::verb::put, prefix + R"(/users/([^/]+))", &update);
}
} // namespace user_routes

router build_router(order_controller& orders)
{
    router r;
    orders.register_routes(r);
    user_routes::register_all(r, "/api/v2");

    // Shape E: verb given as a string and converted, path-only map assigned with operator[].
    r.add_route(http::string_to_verb("GET"), "/metrics", &metrics_handler);
    r.any_method_routes["/debug"] = &debug_handler;
    return r;
}
