// wfrest v0.9.9. Blueprint registration helpers; handlers are declared in api_routes.h.
// Paths below are the FINAL paths: blueprint-relative path + prefix from register_blueprint/add_blueprint
// (main.cc mounts api_v1 at "/api/v1/" and the OrderController blueprint at "/admin").
//
// Expected endpoints (METHOD path -> handler):
//   GET     /api/v1/users               -> list_users                     (*) bp.GET("/")       in users_bp, users_bp at "/users"
//   POST    /api/v1/users               -> create_user                    (*) bp.POST("/", &create_user)
//   GET     /api/v1/users/{id}          -> get_user
//   DELETE  /api/v1/users/{id}          -> delete_user                    (path written "{id}" without leading slash; + AuthAspect)
//   PUT     /api/v1/users/email/{id}    -> lambda@register_user_routes    (compute-queue overload, queue id 2)
//   GET     /api/v1/users/avatar/{id}   -> lambda@register_user_routes    (ROUTE {"GET","PUT"})
//   PUT     /api/v1/users/avatar/{id}   -> lambda@register_user_routes
//   GET     /api/v1/status              -> lambda@register_api_v1
//   GET     /api/v1/reports             -> lambda@register_api_v1         (*)
//   GET     /api/v1/reports/{year}      -> lambda@register_api_v1
//   GET     /admin/orders               -> OrderController::list          (std::bind stored in a wfrest::Handler variable)
//   GET     /admin/order/{order_id}     -> OrderController::show          (lambda capturing this)
//   POST    /admin/checkout             -> OrderController::create        (SeriesHandler lambda capturing this)
//
// (*) Declared in source, but lost at runtime in wfrest v0.9.9: BluePrint::add_blueprint copies only LEAF nodes of
//     the source blueprint's route trie (RouteTableNode::all_routes), so a route whose path is a strict prefix of
//     another route in the same blueprint is silently dropped when that blueprint is mounted. A static analyzer
//     should still report these (source intent); see NOTES.md (g).

#include <functional>
#include <string>

#include "wfrest/BluePrint.h"
#include "wfrest/HttpMsg.h"
#include "workflow/HttpUtil.h"
#include "workflow/WFTaskFactory.h"

#include "api_routes.h"

using namespace wfrest;
using namespace std::placeholders;

bool AuthAspect::before(const HttpReq *req, HttpResp *resp)
{
    if (req->header("Authorization").empty())
    {
        resp->set_status(HttpStatusUnauthorized);
        return false;
    }
    return true;
}

bool AuthAspect::after(const HttpReq *req, HttpResp *resp)
{
    return true;
}

void list_users(const HttpReq *req, HttpResp *resp)
{
    resp->String("[]");
}

void get_user(const HttpReq *req, HttpResp *resp)
{
    resp->String("user " + req->param("id"));
}

void create_user(const HttpReq *req, HttpResp *resp)
{
    resp->set_status(HttpStatusCreated);
}

void delete_user(const HttpReq *req, HttpResp *resp)
{
    resp->set_status(HttpStatusNoContent);
}

void register_user_routes(BluePrint &bp)
{
    bp.GET("/", list_users);
    bp.POST("/", &create_user);
    bp.GET("/{id}", get_user);
    bp.DELETE("{id}", delete_user, AuthAspect());

    bp.PUT("/email/{id}", 2, [](const HttpReq *req, HttpResp *resp)
    {
        resp->String("email updated for " + req->param("id"));
    });

    bp.ROUTE("/avatar/{id}", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String(std::string(req->get_method()) + " avatar");
    }, {"GET", "PUT"});
}

void register_api_v1(BluePrint &api)
{
    BluePrint users_bp;
    register_user_routes(users_bp);
    api.add_blueprint(users_bp, "/users");

    api.GET("/status", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String("up");
    });

    api.GET("/reports", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String("all reports");
    });

    api.GET("/reports/{year}", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String("reports for " + req->param("year"));
    });
}

void OrderController::list(const HttpReq *req, HttpResp *resp)
{
    resp->String(std::to_string(store_.orders.size()));
}

void OrderController::show(const HttpReq *req, HttpResp *resp)
{
    resp->String(store_.orders[req->param("order_id")]);
}

void OrderController::create(const HttpReq *req, HttpResp *resp, SeriesWork *series)
{
    store_.orders[std::to_string(store_.orders.size())] = req->body();
    resp->set_status(HttpStatusCreated);
}

void OrderController::attach(BluePrint &bp)
{
    // A bare std::bind(...) argument is ambiguous between the Handler and SeriesHandler overloads
    // (bind ignores surplus arguments), so real code stores it in a typed variable first.
    Handler list_handler = std::bind(&OrderController::list, this, _1, _2);
    bp.GET("/orders", list_handler);

    bp.GET("/order/{order_id}", [this](const HttpReq *req, HttpResp *resp)
    {
        show(req, resp);
    });

    bp.POST("/checkout", [this](const HttpReq *req, HttpResp *resp, SeriesWork *series)
    {
        create(req, resp, series);
    });
}
