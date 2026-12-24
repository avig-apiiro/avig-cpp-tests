// Drogon v1.9.14 - class-based HttpController (generated shape: `drogon_ctl create controller -h api::v1::Users`).
//
// METHOD_ADD prefixes "/" + demangled class name with "::" -> "/", i.e. "/api/v1/Users" for api::v1::Users.
// ADD_METHOD_TO and ADD_METHOD_VIA_REGEX use the path as-is (absolute). Router matches case-insensitively.
//
// Expected endpoints (handlers are declared here, defined in api_v1_Users.cc):
//   GET            /api/v1/Users                    -> api::v1::Users::list          METHOD_ADD, "" pattern
//   POST           /api/v1/Users                    -> api::v1::Users::create        METHOD_ADD, "" pattern
//   GET            /api/v1/Users/{1}                -> api::v1::Users::getOne        METHOD_ADD, "/{1}"
//   PUT,PATCH      /api/v1/Users/{id}               -> api::v1::Users::update        METHOD_ADD, two methods
//   DELETE,OPTIONS /api/v1/Users/{1:id}             -> api::v1::Users::remove        METHOD_ADD + middleware names
//   POST           /api/v1/Users/token              -> api::v1::Users::login         query part "?userId={1}&passwd={2}" dropped
//   GET            /api/v1/Users/{1}/info           -> api::v1::Users::getInfo       query part "?token={2}" dropped
//   ANY            /api/v1/Users/ping               -> api::v1::Users::ping          no method => all methods; pattern without leading '/'
//   GET            /api/v1/Users/                   -> api::v1::Users::index         "/" pattern => trailing slash (distinct from "")
//   GET            /search/{}/{}                    -> api::v1::Users::search        ADD_METHOD_TO (absolute)
//   GET            /users/[0-9]+/avatar             -> api::v1::Users::avatar        ADD_METHOD_TO with inline regex
//   GET            /profiles/(\w+)/(\d+)            -> api::v1::Users::profile       ADD_METHOD_VIA_REGEX
//   GET            /api/v1/Users/me                 -> api::v1::Users::me            coroutine handler (Task<HttpResponsePtr>)
//   GET            /api/v1/Reports/daily            -> api::v1::Reports::daily       HttpController<T,false>; active only after
//   POST           /reports/run                     -> api::v1::Reports::run           app().registerController(...) (main.cc)
//   GET            /api/v1/Accounts/{1}             -> api::v1::Accounts::getOne     C++17 nested-namespace syntax; handler in a base class
#pragma once

#include <drogon/HttpController.h>

using namespace drogon;

namespace api
{
namespace v1
{
class Users : public drogon::HttpController<Users>
{
  public:
    METHOD_LIST_BEGIN
    METHOD_ADD(Users::list, "", Get);
    METHOD_ADD(Users::create, "", Post, "JsonBodyFilter");
    METHOD_ADD(Users::getOne, "/{1}", Get);
    METHOD_ADD(Users::update, "/{id}", Put, Patch);
    METHOD_ADD(Users::remove, "/{1:id}", Delete, Options, "LoginFilter", "api::v1::AdminMiddleware");
    METHOD_ADD(Users::login, "/token?userId={1}&passwd={2}", Post);
    METHOD_ADD(Users::getInfo, "/{1}/info?token={2}", Get);
    METHOD_ADD(Users::ping, "ping");
    METHOD_ADD(Users::index, "/", Get);
    ADD_METHOD_TO(Users::search, "/search/{}/{}", Get);
    ADD_METHOD_TO(Users::avatar, "/users/[0-9]+/avatar", Get);
    ADD_METHOD_VIA_REGEX(Users::profile, "/profiles/(\\w+)/(\\d+)", Get);
    METHOD_ADD(Users::me, "/me", Get);
    METHOD_LIST_END

    void list(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);
    void create(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);
    void getOne(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id) const;
    void update(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id);
    void remove(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id);
    void login(const HttpRequestPtr &req,
               std::function<void(const HttpResponsePtr &)> &&callback,
               std::string &&userId,
               const std::string &password);
    void getInfo(const HttpRequestPtr &req,
                 std::function<void(const HttpResponsePtr &)> &&callback,
                 std::string userId,
                 const std::string &token) const;
    void ping(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);
    void index(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);
    void search(const HttpRequestPtr &req,
                std::function<void(const HttpResponsePtr &)> &&callback,
                const std::string &field,
                const std::string &value);
    void avatar(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);
    void profile(const HttpRequestPtr &req,
                 std::function<void(const HttpResponsePtr &)> &&callback,
                 std::string &&name,
                 int number);
    Task<HttpResponsePtr> me(HttpRequestPtr req);
};

// AutoCreation = false: needs a non-default constructor, registered manually with app().registerController(...).
class Reports : public drogon::HttpController<Reports, false>
{
  public:
    explicit Reports(std::string dbName) : dbName_(std::move(dbName))
    {
    }

    METHOD_LIST_BEGIN
    METHOD_ADD(Reports::daily, "/daily", Get);
    ADD_METHOD_TO(Reports::run, "/reports/run", Post);
    METHOD_LIST_END

    void daily(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);
    void run(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback);

  private:
    std::string dbName_;
};
}  // namespace v1
}  // namespace api

// A handler may be inherited from a non-controller base class (drogon_ctl's restful template also uses
// `class X : public drogon::HttpController<X>, public XBase`), so `X::getOne` is not necessarily declared in X.
class AccountsBase
{
  public:
    void getOne(const HttpRequestPtr &req, std::function<void(const HttpResponsePtr &)> &&callback, int id);
};

namespace api::v1
{
class Accounts : public drogon::HttpController<Accounts>, public AccountsBase
{
  public:
    METHOD_LIST_BEGIN
    METHOD_ADD(Accounts::getOne, "/{1}", Get, Options);
    METHOD_LIST_END
};
}  // namespace api::v1
