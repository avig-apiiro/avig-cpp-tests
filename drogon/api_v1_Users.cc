// Drogon v1.9.14 - out-of-line handler definitions for the controllers declared in api_v1_Users.h.
//
// Expected endpoints: none are registered in this file. The routes are declared by METHOD_ADD / ADD_METHOD_TO /
// ADD_METHOD_VIA_REGEX inside the class bodies in api_v1_Users.h; this file only implements the handlers, e.g.
//   GET /api/v1/Users/{1}/info  -> api::v1::Users::getInfo  (defined below as `void Users::getInfo(...) const`)
//   GET /api/v1/Users/me        -> api::v1::Users::me       (coroutine)
//   GET /api/v1/Accounts/{1}    -> AccountsBase::getOne      (inherited by api::v1::Accounts)
#include "api_v1_Users.h"

using namespace api::v1;

void Users::list(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback)
{
    Json::Value ret(Json::arrayValue);
    callback(HttpResponse::newHttpJsonResponse(ret));
}

void Users::create(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback)
{
    auto json = req->getJsonObject();
    auto resp = HttpResponse::newHttpResponse();
    resp->setStatusCode(k201Created);
    callback(resp);
}

void Users::getOne(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id) const
{
    callback(HttpResponse::newHttpResponse());
}

void Users::update(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id)
{
    callback(HttpResponse::newHttpResponse());
}

void Users::remove(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id)
{
    callback(HttpResponse::newHttpResponse());
}

void Users::login(const HttpRequestPtr &req,
                  std::function<void(const HttpResponsePtr &)> &&callback,
                  std::string &&userId,
                  const std::string &password)
{
    Json::Value ret;
    ret["token"] = drogon::utils::getUuid();
    callback(HttpResponse::newHttpJsonResponse(ret));
}

void Users::getInfo(const HttpRequestPtr &req,
                    std::function<void(const HttpResponsePtr &)> &&callback,
                    std::string userId,
                    const std::string &token) const
{
    Json::Value ret;
    ret["user_id"] = userId;
    callback(HttpResponse::newHttpJsonResponse(ret));
}

void Users::ping(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback)
{
    callback(HttpResponse::newHttpResponse());
}

void Users::index(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback)
{
    callback(HttpResponse::newHttpResponse());
}

void Users::search(const HttpRequestPtr &req,
                   std::function<void(const HttpResponsePtr &)> &&callback,
                   const std::string &field,
                   const std::string &value)
{
    callback(HttpResponse::newHttpResponse());
}

void Users::avatar(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback)
{
    callback(HttpResponse::newHttpResponse());
}

void Users::profile(const HttpRequestPtr &req,
                    std::function<void(const HttpResponsePtr &)> &&callback,
                    std::string &&name,
                    int number)
{
    callback(HttpResponse::newHttpResponse());
}

Task<HttpResponsePtr> Users::me(HttpRequestPtr req)
{
    co_return HttpResponse::newHttpResponse();
}

void Reports::daily(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback)
{
    callback(HttpResponse::newHttpResponse());
}

void Reports::run(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback)
{
    callback(HttpResponse::newHttpResponse());
}

void AccountsBase::getOne(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id)
{
    callback(HttpResponse::newHttpResponse());
}
