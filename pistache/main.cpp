// Pistache (pistacheio/pistache) — Rest::Router API. Written against the router API of
// release v0.4.26 (identical in master, version.txt 0.5.18.20261115).
//
// Expected endpoints (paths as written; Pistache strips leading/trailing '/' internally):
//   GET     /health                         -> lambda (inline, returns Rest::Route::Result::Ok)
//   GET     /version                        -> handleVersion (free function via Routes::bind)
//   POST    /items                          -> InventoryService::createItem (member fn via Routes::bind(&C::m, this))
//   GET     /items/:id                      -> InventoryService::getItem
//   PUT     /items/:id                      -> InventoryService::replaceItem
//   PATCH   /items/:id                      -> InventoryService::patchItem
//   DELETE  /items/:id                      -> InventoryService::deleteItem
//   OPTIONS /items                          -> InventoryService::itemsOptions
//   HEAD    /items/:id                      -> InventoryService::itemExists (const member fn)
//   GET     /items/:id/history/:page?       -> InventoryService::getHistory   (":page?" = optional param)
//   GET     /files/*                        -> InventoryService::serveStatic  (splat; STATIC FILE handler via Http::serveFile)
//   GET     /say/*/to/*                     -> lambda (two splats)
//   POST    /metrics/:name                  -> lambda (router.post member-call form)
//   GET     /metrics/:name                  -> handleGetMetric (router.get + Routes::bind free fn)
//   DELETE  /metrics/:name                  -> handleDeleteMetric (router.del)
//   PUT     /metrics/:name                  -> lambda (router.put)
//   PATCH   /metrics/:name                  -> lambda (router.patch)
//   OPTIONS /metrics                        -> lambda (router.options)
//   HEAD    /metrics/:name                  -> lambda (router.head)
//   TRACE   /debug/trace                    -> lambda (router.addRoute(Http::Method::Trace, ...))
//   GET     /admin/reload                   -> AdminHandler::reload (shared_ptr object via Routes::bind(&C::m, sp))
//   (any)   <not found>                     -> lambda (Routes::NotFound — fallback, not an endpoint)
//   (any)   <fallback>                      -> legacyFallback (router.addCustomHandler — catch-all, not an endpoint)
//   GET     /admin/reload  REMOVED at runtime by Routes::Remove (see toggleAdmin)
// Middleware (not endpoints): Routes::middleware(&checkAuth)

#include <pistache/endpoint.h>
#include <pistache/http.h>
#include <pistache/router.h>

#include <memory>
#include <string>

using namespace Pistache;

void handleVersion(const Rest::Request&, Http::ResponseWriter response)
{
    response.send(Http::Code::Ok, "1.0.0");
}

void handleGetMetric(const Rest::Request& request, Http::ResponseWriter response)
{
    auto name = request.param(":name").as<std::string>();
    response.send(Http::Code::Ok, name);
}

void handleDeleteMetric(const Rest::Request&, Http::ResponseWriter response)
{
    response.send(Http::Code::No_Content);
}

bool checkAuth(Http::Request& request, Http::ResponseWriter& response)
{
    if (!request.headers().has("Authorization"))
    {
        response.send(Http::Code::Unauthorized);
        return false;
    }
    return true;
}

Rest::Route::Result legacyFallback(const Rest::Request&, Http::ResponseWriter)
{
    return Rest::Route::Result::Failure;
}

class AdminHandler
{
public:
    void reload(const Rest::Request&, Http::ResponseWriter response)
    {
        response.send(Http::Code::Accepted);
    }
};

class InventoryService
{
public:
    explicit InventoryService(Address addr)
        : endpoint_(std::make_shared<Http::Endpoint>(addr))
        , router_(std::make_shared<Rest::Router>())
        , admin_(std::make_shared<AdminHandler>())
    { }

    void init()
    {
        endpoint_->init(Http::Endpoint::options().threads(2));
        setupRoutes();
    }

    void start()
    {
        // Mutable router form: Rest::Router::handler(shared_ptr<Router>). The other form is router.handler().
        endpoint_->setHandler(Rest::Router::handler(router_));
        endpoint_->serve();
    }

    void toggleAdmin()
    {
        Rest::Routes::Remove(*router_, Http::Method::Get, "/admin/reload");
    }

private:
    void setupRoutes()
    {
        using namespace Rest;
        Router& router = *router_;

        router.addMiddleware(Routes::middleware(&checkAuth));

        // Form 1: free functions in namespace Rest::Routes — Routes::<Verb>(router, path, handler)
        Routes::Get(router, "/health", [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Ok, "ok");
            return Rest::Route::Result::Ok;
        });
        Routes::Get(router, "/version", Routes::bind(&handleVersion));
        Routes::Post(router, "/items", Routes::bind(&InventoryService::createItem, this));
        Routes::Get(router, "/items/:id", Routes::bind(&InventoryService::getItem, this));
        Routes::Put(router, "/items/:id", Routes::bind(&InventoryService::replaceItem, this));
        Routes::Patch(router, "/items/:id", Routes::bind(&InventoryService::patchItem, this));
        Routes::Delete(router, "/items/:id", Routes::bind(&InventoryService::deleteItem, this));
        Routes::Options(router, "/items", Routes::bind(&InventoryService::itemsOptions, this));
        Routes::Head(router, "/items/:id", Routes::bind(&InventoryService::itemExists, this));
        Routes::Get(router, "/items/:id/history/:page?", Routes::bind(&InventoryService::getHistory, this));
        Routes::Get(router, "/files/*", Routes::bind(&InventoryService::serveStatic, this));
        Routes::Get(router, "/say/*/to/*", [](const Rest::Request& request, Http::ResponseWriter response) {
            auto what = request.splatAt(0).as<std::string>();
            auto who  = request.splatAt(1).as<std::string>();
            response.send(Http::Code::Ok, what + " " + who);
            return Rest::Route::Result::Ok;
        });

        // Form 2: Router member functions — router.<verb>(path, handler); DELETE is `del`
        router.post("/metrics/:name", [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Created);
            return Rest::Route::Result::Ok;
        });
        router.get("/metrics/:name", Routes::bind(&handleGetMetric));
        router.del("/metrics/:name", Routes::bind(&handleDeleteMetric));
        router.put("/metrics/:name", [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Ok);
            return Rest::Route::Result::Ok;
        });
        router.patch("/metrics/:name", [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Ok);
            return Rest::Route::Result::Ok;
        });
        router.options("/metrics", [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Ok);
            return Rest::Route::Result::Ok;
        });
        router.head("/metrics/:name", [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Ok);
            return Rest::Route::Result::Ok;
        });

        // Form 3: explicit method enum — router.addRoute(Http::Method::X, path, handler)
        router.addRoute(Http::Method::Trace, "/debug/trace", [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Ok);
            return Rest::Route::Result::Ok;
        });

        // Handler object held by shared_ptr (Routes::bind overload taking std::shared_ptr<Obj>)
        Routes::Get(router, "/admin/reload", Routes::bind(&AdminHandler::reload, admin_));

        // Fallbacks — not endpoints
        Routes::NotFound(router, [](const Rest::Request&, Http::ResponseWriter response) {
            response.send(Http::Code::Not_Found, "nope");
            return Rest::Route::Result::Ok;
        });
        router.addCustomHandler(&legacyFallback);
    }

    void createItem(const Rest::Request& request, Http::ResponseWriter response)
    {
        response.send(Http::Code::Created, request.body());
    }

    void getItem(const Rest::Request& request, Http::ResponseWriter response)
    {
        auto id = request.param(":id").as<int>();
        response.send(Http::Code::Ok, std::to_string(id));
    }

    void replaceItem(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok); }
    void patchItem(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok); }
    void deleteItem(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::No_Content); }
    void itemsOptions(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok); }

    void itemExists(const Rest::Request&, Http::ResponseWriter response) const
    {
        response.send(Http::Code::Ok);
    }

    void getHistory(const Rest::Request& request, Http::ResponseWriter response)
    {
        int page = 0;
        if (request.hasParam(":page"))
        {
            page = request.param(":page").as<int>();
        }
        response.send(Http::Code::Ok, std::to_string(page));
    }

    void serveStatic(const Rest::Request& request, Http::ResponseWriter response)
    {
        auto file = request.splatAt(0).as<std::string>();
        Http::serveFile(response, "/var/www/" + file);
    }

    std::shared_ptr<Http::Endpoint> endpoint_;
    std::shared_ptr<Rest::Router> router_;
    std::shared_ptr<AdminHandler> admin_;
};

int main()
{
    InventoryService service(Address(Ipv4::any(), Port(9080)));
    service.init();
    service.start();
}
