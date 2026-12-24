// cpprestsdk (Casablanca) v2.10.19 — member-function handlers; listener base path is NOT in this file.
// Base paths come from server_main.cpp: UsersController -> "/v1/users", AdminHandler -> "/admin".
//
// Expected endpoints (listener level):
//   GET    /v1/users/*  -> svc::UsersController::handleGet     (std::bind member pointer)
//   POST   /v1/users/*  -> svc::UsersController::handlePost    (std::bind member pointer)
//   PUT    /v1/users/*  -> svc::UsersController::handlePut     ([this] lambda)
//   DELETE /v1/users/*  -> svc::UsersController::handleDelete  (std::bind, methods::DEL)
//   HEAD   /v1/users/*  -> svc::UsersController::handleHead    (std::bind with fully qualified web::http::methods::HEAD)
//   GET    /admin/*     -> svc::AdminHandler::handle_get
//   POST   /admin/*     -> svc::AdminHandler::handle_post
//
// Expected endpoints (hand-written sub-routes inside handlers):
//   GET    /v1/users                  -> UsersController::handleGet   (no segments)
//   GET    /v1/users/{id}             -> UsersController::handleGet   (path[0])
//   GET    /v1/users/{id}/orders      -> UsersController::handleGet   (path[1] == "orders")
//   POST   /v1/users                  -> UsersController::handlePost
//   PUT    /v1/users/{id}             -> UsersController::handlePut
//   DELETE /v1/users/{id}             -> UsersController::handleDelete
//   GET    /admin/stats               -> AdminHandler::handle_get     (relative_uri().path() == U("/stats"))
//   POST   /admin/reload              -> AdminHandler::handle_post    (switch on first segment)

#include "users_controller.h"

#include <functional>

using namespace std::placeholders;

namespace svc
{
void UsersController::initRestOpHandlers()
{
    _listener.support(methods::GET, std::bind(&UsersController::handleGet, this, std::placeholders::_1));
    _listener.support(methods::POST, std::bind(&UsersController::handlePost, this, _1));
    _listener.support(methods::PUT, [this](http_request message) { handlePut(message); });
    _listener.support(methods::DEL, std::bind(&UsersController::handleDelete, this, _1));
    _listener.support(web::http::methods::HEAD, std::bind(&UsersController::handleHead, this, _1));
}

void UsersController::handleGet(http_request message)
{
    auto path = requestPath(message);
    if (path.empty())
    {
        message.reply(status_codes::OK, json::value::array());
    }
    else if (path.size() == 1)
    {
        json::value user = json::value::object();
        user[U("id")] = json::value::string(path[0]);
        message.reply(status_codes::OK, user);
    }
    else if (path.size() == 2 && path[1] == U("orders"))
    {
        message.reply(status_codes::OK, json::value::array());
    }
    else
    {
        message.reply(status_codes::NotFound);
    }
}

void UsersController::handlePost(http_request message)
{
    message.extract_json().then([message](json::value body) { message.reply(status_codes::Created, body); });
}

void UsersController::handlePut(http_request message)
{
    auto path = requestPath(message);
    if (path.size() != 1)
    {
        message.reply(status_codes::BadRequest);
        return;
    }
    message.reply(status_codes::OK);
}

void UsersController::handleDelete(http_request message)
{
    auto path = requestPath(message);
    message.reply(path.size() == 1 ? status_codes::NoContent : status_codes::BadRequest);
}

void UsersController::handleHead(http_request message)
{
    message.reply(status_codes::OK);
}

AdminHandler::AdminHandler(utility::string_t url) : m_listener(url)
{
    m_listener.support(methods::GET, std::bind(&AdminHandler::handle_get, this, std::placeholders::_1));
    m_listener.support(methods::POST, std::bind(&AdminHandler::handle_post, this, std::placeholders::_1));
}

void AdminHandler::handle_get(http_request message)
{
    if (message.relative_uri().path() == U("/stats"))
    {
        message.reply(status_codes::OK, json::value::object());
        return;
    }
    message.reply(status_codes::NotFound);
}

void AdminHandler::handle_post(http_request message)
{
    auto segments = uri::split_path(uri::decode(message.relative_uri().path()));
    if (!segments.empty() && segments[0] == U("reload"))
    {
        message.reply(status_codes::Accepted);
        return;
    }
    message.reply(status_codes::NotFound);
}
} // namespace svc
