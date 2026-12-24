// Pistache (pistacheio/pistache) v0.4.26 / master — Rest::Description (Swagger) route API,
// Swagger UI static mount, and wiring of the cross-file controllers from user_controller.hpp.
//
// Expected endpoints:
//   GET     /ping                          -> handlePing                      (desc.route(desc.get(..)).bind(&fn), .hide() = docs only)
//   GET     /status                        -> ShopServer::status              (desc.route("/status", Http::Method::Get, ...))
//   GET     /v3/products/all               -> ShopServer::listProducts        (desc.path("/v3").path("/products") prefix)
//   GET     /v3/products/search            -> ShopServer::searchProducts      (SubPath::route(name, Http::Method, ...))
//   POST    /v3/products/:sku              -> ShopServer::createProduct
//   PUT     /v3/products/:sku              -> ShopServer::replaceProduct
//   PATCH   /v3/products/:sku              -> ShopServer::patchProduct
//   DELETE  /v3/products/:sku              -> ShopServer::deleteProduct       (desc.del)
//   POST    /v3/products/:sku/reviews      -> ShopServer::addReview           (nested SubPath)
//   HEAD    /v3/products/:sku/image        -> ShopServer::imageExists
//   OPTIONS /v3/products                   -> ShopServer::productsOptions     (empty fragment "" on SubPath)
//   (any)   /docs, /docs/*                 -> Swagger UI — STATIC FILE MOUNT of /opt/swagger-ui (Swagger::install, custom handler)
//   (any)   /openapi.json                  -> Swagger JSON document (Swagger::install, custom handler)
//   GET     /api/v2/users                  -> app::UserController::listUsers   (registered in user_controller.hpp)
//   GET     /api/v2/users/:id              -> app::UserController::getUser
//   POST    /api/v2/users                  -> app::UserController::createUser
//   DELETE  /api/v2/users/:id              -> app::UserController::deleteUser
//   GET     /api/v1/orders                 -> app::OrderHandlers::listOrders   (registered in user_controller.hpp)
//   POST    /api/v1/orders/:id/cancel      -> app::OrderHandlers::cancelOrder
// NOTE: desc.basePath("/api") does NOT prefix routes; it is only emitted into the Swagger JSON
// (and stripped from documented paths that already start with it).

#include <pistache/description.h>
#include <pistache/endpoint.h>
#include <pistache/http.h>
#include <pistache/router.h>
#include <pistache/serializer/rapidjson.h>

#include "user_controller.hpp"

#include <memory>

using namespace Pistache;

void handlePing(const Rest::Request&, Http::ResponseWriter response)
{
    response.send(Http::Code::Ok, "pong");
}

class ShopServer
{
public:
    explicit ShopServer(Address addr)
        : endpoint_(std::make_shared<Http::Endpoint>(addr))
        , desc_("Shop API", "3.0")
        , users_("/api/v2")
        , orders_(std::make_shared<app::OrderHandlers>())
    { }

    void init()
    {
        endpoint_->init(Http::Endpoint::options().threads(4));
        describe();
    }

    void start()
    {
        router_.initFromDescription(desc_); // alternative: auto router = Rest::Router::fromDescription(desc_);

        Rest::Swagger swagger(desc_);
        swagger
            .uiPath("/docs")
            .uiDirectory("/opt/swagger-ui")
            .apiPath("/openapi.json")
            .serializer(&Rest::Serializer::rapidJson)
            .install(router_);

        users_.registerRoutes(router_);
        app::setupOrderRoutes(router_, orders_);

        endpoint_->setHandler(router_.handler());
        endpoint_->serve();
    }

private:
    void describe()
    {
        desc_
            .schemes(Rest::Scheme::Http)
            .basePath("/api")
            .produces(MIME(Application, Json))
            .consumes(MIME(Application, Json));

        desc_
            .route(desc_.get("/ping"))
            .bind(&handlePing)
            .hide();

        desc_
            .route("/status", Http::Method::Get, "Service status")
            .bind(&ShopServer::status, this);

        auto versionPath  = desc_.path("/v3");
        auto productsPath = versionPath.path("/products");

        productsPath
            .route(desc_.get("/all"))
            .bind(&ShopServer::listProducts, this)
            .response(Http::Code::Ok, "All products");

        productsPath
            .route("/search", Http::Method::Get, "Search products")
            .bind(&ShopServer::searchProducts, this);

        productsPath
            .route(desc_.post("/:sku"), "Create a product")
            .bind(&ShopServer::createProduct, this)
            .parameter<Rest::Type::String>("sku", "Product SKU");

        productsPath.route(desc_.put("/:sku")).bind(&ShopServer::replaceProduct, this);
        productsPath.route(desc_.patch("/:sku")).bind(&ShopServer::patchProduct, this);
        productsPath.route(desc_.del("/:sku")).bind(&ShopServer::deleteProduct, this);
        productsPath.route(desc_.options("")).bind(&ShopServer::productsOptions, this);

        auto productPath = productsPath.path("/:sku");
        productPath.parameter<Rest::Type::String>("sku", "Product SKU");
        productPath.route(desc_.post("/reviews"), "Add a review").bind(&ShopServer::addReview, this);
        productPath.route(desc_.head("/image")).bind(&ShopServer::imageExists, this);
    }

    void status(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok, "up"); }
    void listProducts(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok, "[]"); }
    void searchProducts(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok, "[]"); }
    void createProduct(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Created); }
    void replaceProduct(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok); }
    void patchProduct(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok); }
    void deleteProduct(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::No_Content); }
    void productsOptions(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok); }
    void addReview(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Created); }
    void imageExists(const Rest::Request&, Http::ResponseWriter response) { response.send(Http::Code::Ok); }

    std::shared_ptr<Http::Endpoint> endpoint_;
    Rest::Description desc_;
    Rest::Router router_;
    app::UserController users_;
    std::shared_ptr<app::OrderHandlers> orders_;
};

int main()
{
    ShopServer server(Address(Ipv4::any(), Port(9080)));
    server.init();
    server.start();
}
