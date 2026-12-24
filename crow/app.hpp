// Crow (CrowCpp/Crow) v1.3.5 - shared declarations. Defines no endpoints itself.
//
// Expected endpoints: none in this file. It declares:
//   - AppT, the application type (crow::App<...> with middlewares), used by the other files;
//   - UserController, a class-based controller whose routes live in user_controller.cpp;
//   - register_api_blueprints(), a registration helper defined in api_blueprints.cpp.
// Note: user_controller.cpp and api_blueprints.cpp do NOT include "crow.h" directly; they
// get Crow only through this project header (a common real-world shape).

#pragma once

#include <crow.h>

#include <string>

struct RequestLogger
{
    struct context
    {};

    void before_handle(crow::request& req, crow::response& /*res*/, context& /*ctx*/)
    {
        CROW_LOG_INFO << "Request to " << req.url;
    }

    void after_handle(crow::request& /*req*/, crow::response& /*res*/, context& /*ctx*/)
    {}
};

struct AdminGuard : crow::ILocalMiddleware
{
    struct context
    {};

    void before_handle(crow::request& req, crow::response& res, context& /*ctx*/)
    {
        if (req.get_header_value("X-Admin") != "1")
        {
            res.code = 403;
            res.end();
        }
    }

    void after_handle(crow::request& /*req*/, crow::response& /*res*/, context& /*ctx*/)
    {}
};

using AppT = crow::App<RequestLogger, AdminGuard>;

class UserController
{
public:
    explicit UserController(AppT& app) : app_(app) {}

    void register_routes();

    AppT& crow_app() { return app_; }

private:
    crow::response list_users(const crow::request& req);
    crow::response get_user(int id);
    crow::response create_user(const crow::request& req);
    crow::response update_user(const crow::request& req, int id);
    void delete_user(crow::response& res, int id);
    std::string avatar(int id, std::string size);

    AppT& app_;
};

void register_api_blueprints(AppT& app, crow::Blueprint& api);
