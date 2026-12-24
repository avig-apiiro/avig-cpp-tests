// Crow (CrowCpp/Crow) v1.3.5 - class-based controller. Crow has no controller base class or
// attribute/annotation routing: a "controller" is a plain class whose method registers routes on an
// app reference and forwards to member functions. This file never includes "crow.h" itself.
//
// Expected endpoints (registered when main.cpp calls UserController::register_routes()):
//   GET     /users                    -> UserController::list_users    (lambda capturing this, forwards)
//   GET     /users/<int>              -> UserController::get_user      (std::bind member pointer)
//   POST    /users                    -> UserController::create_user   (lambda capturing this, forwards)
//   PUT     /users/<int>              -> UserController::update_user   (lambda capturing [&], app via accessor call)
//   DELETE  /users/<int>              -> UserController::delete_user   (std::function holding a lambda)
//   GET     /users/<int>/avatar/<string> -> UserController::avatar     (route_dynamic; path = kUsersRoot + "/<int>/avatar/<string>")

#include "app.hpp"

#include <functional>
#include <string>

namespace
{
const std::string kUsersRoot = "/users";
}

void UserController::register_routes()
{
    // Handler = lambda capturing `this` that forwards to a member function (the dominant pattern).
    CROW_ROUTE(app_, "/users")
    ([this](const crow::request& req) {
        return list_users(req);
    });

    // Handler = std::bind over a member-function pointer. A bare &UserController::get_user is NOT accepted.
    CROW_ROUTE(app_, "/users/<int>")
    (std::bind(&UserController::get_user, this, std::placeholders::_1));

    CROW_ROUTE(app_, "/users")
      .methods(crow::HTTPMethod::Post)([this](const crow::request& req) {
          return this->create_user(req);
      });

    // First macro argument is an arbitrary expression (here a call), not necessarily a variable named app.
    CROW_ROUTE(crow_app(), "/users/<int>")
      .methods("PUT"_method)([&](const crow::request& req, int id) {
          return update_user(req, id);
      });

    // Handler held in a std::function variable defined before the registration.
    std::function<void(crow::response&, int)> onDelete = [this](crow::response& res, int id) {
        delete_user(res, id);
    };
    CROW_ROUTE(app_, "/users/<int>").methods(crow::HTTPMethod::Delete)(onDelete);

    // Non-literal path: CROW_ROUTE needs a constant expression, so runtime strings go through route_dynamic.
    app_.route_dynamic(kUsersRoot + "/<int>/avatar/<string>")([this](int id, std::string size) {
        return avatar(id, size);
    });
}

crow::response UserController::list_users(const crow::request& req)
{
    const char* page = req.url_params.get("page");
    crow::json::wvalue body;
    body["page"] = page == nullptr ? "1" : page;
    return crow::response{body};
}

crow::response UserController::get_user(int id)
{
    crow::json::wvalue body;
    body["id"] = id;
    return crow::response{body};
}

crow::response UserController::create_user(const crow::request& req)
{
    auto json = crow::json::load(req.body);
    if (!json)
    {
        return crow::response(400);
    }
    return crow::response(201);
}

crow::response UserController::update_user(const crow::request& req, int id)
{
    return crow::response(200, std::to_string(id) + ":" + req.body);
}

void UserController::delete_user(crow::response& res, int id)
{
    res.code = 204;
    res.add_header("X-Deleted", std::to_string(id));
    res.end();
}

std::string UserController::avatar(int id, std::string size)
{
    return std::to_string(id) + "/" + size;
}
