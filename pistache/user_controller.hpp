// Pistache (pistacheio/pistache) v0.4.26 / master — cross-file controller pattern.
// Pistache has NO route groups / sub-routers / mount / prefix API. "Groups" are hand-rolled:
// a controller class owns its handlers and receives the Router by reference in a registration
// method; prefixes are plain std::string concatenation. The router and the prefix come from server.cpp.
//
// Expected endpoints (server.cpp constructs UserController("/api/v2") and calls setupOrderRoutes):
//   GET    /api/v2/users              -> app::UserController::listUsers
//   GET    /api/v2/users/:id          -> app::UserController::getUser
//   POST   /api/v2/users              -> app::UserController::createUser
//   DELETE /api/v2/users/:id          -> app::UserController::deleteUser
//   GET    /api/v1/orders             -> app::OrderHandlers::listOrders
//   POST   /api/v1/orders/:id/cancel  -> app::OrderHandlers::cancelOrder
// "/api/v2" is a constructor argument supplied in server.cpp (needs whole-project dataflow);
// "/api/v1/orders" is a file-local constant (single-file constant propagation suffices).
#pragma once

#include <pistache/http.h>
#include <pistache/router.h>

#include <memory>
#include <string>
#include <utility>

namespace app
{
    inline const std::string kOrdersPrefix = "/api/v1/orders";

    class UserController
    {
    public:
        explicit UserController(std::string basePath)
            : basePath_(std::move(basePath))
        { }

        void registerRoutes(Pistache::Rest::Router& router)
        {
            using namespace Pistache::Rest;
            const std::string users = basePath_ + "/users";
            Routes::Get(router, users, Routes::bind(&UserController::listUsers, this));
            Routes::Get(router, users + "/:id", Routes::bind(&UserController::getUser, this));
            Routes::Post(router, users, Routes::bind(&UserController::createUser, this));
            Routes::Delete(router, users + "/:id", Routes::bind(&UserController::deleteUser, this));
        }

        void listUsers(const Pistache::Rest::Request&, Pistache::Http::ResponseWriter response)
        {
            response.send(Pistache::Http::Code::Ok, "[]");
        }

        void getUser(const Pistache::Rest::Request& request, Pistache::Http::ResponseWriter response)
        {
            response.send(Pistache::Http::Code::Ok, request.param(":id").as<std::string>());
        }

        void createUser(const Pistache::Rest::Request& request, Pistache::Http::ResponseWriter response)
        {
            response.send(Pistache::Http::Code::Created, request.body());
        }

        void deleteUser(const Pistache::Rest::Request&, Pistache::Http::ResponseWriter response)
        {
            response.send(Pistache::Http::Code::No_Content);
        }

    private:
        std::string basePath_;
    };

    class OrderHandlers
    {
    public:
        void listOrders(const Pistache::Rest::Request&, Pistache::Http::ResponseWriter response)
        {
            response.send(Pistache::Http::Code::Ok, "[]");
        }

        void cancelOrder(const Pistache::Rest::Request&, Pistache::Http::ResponseWriter response)
        {
            response.send(Pistache::Http::Code::Ok);
        }
    };

    // Free registration function: router by reference, handler object as shared_ptr.
    inline void setupOrderRoutes(Pistache::Rest::Router& router, const std::shared_ptr<OrderHandlers>& handlers)
    {
        using namespace Pistache::Rest;
        router.get(kOrdersPrefix, Routes::bind(&OrderHandlers::listOrders, handlers));
        router.post(kOrdersPrefix + "/:id/cancel", Routes::bind(&OrderHandlers::cancelOrder, handlers));
    }
}
