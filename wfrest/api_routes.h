// wfrest v0.9.9. Declarations only; no routes are registered in this header.
// Routes are registered in api_routes.cc (helpers taking BluePrint&) and mounted in main.cc via register_blueprint.
#pragma once

#include <map>
#include <string>

#include "wfrest/BluePrint.h"
#include "wfrest/Aspect.h"

struct AuthAspect : public wfrest::Aspect
{
    bool before(const wfrest::HttpReq *req, wfrest::HttpResp *resp) override;
    bool after(const wfrest::HttpReq *req, wfrest::HttpResp *resp) override;
};

void list_users(const wfrest::HttpReq *req, wfrest::HttpResp *resp);
void get_user(const wfrest::HttpReq *req, wfrest::HttpResp *resp);
void create_user(const wfrest::HttpReq *req, wfrest::HttpResp *resp);
void delete_user(const wfrest::HttpReq *req, wfrest::HttpResp *resp);

void register_user_routes(wfrest::BluePrint &bp);
void register_api_v1(wfrest::BluePrint &api);

struct OrderStore
{
    std::map<std::string, std::string> orders;
};

class OrderController
{
public:
    explicit OrderController(OrderStore &store) : store_(store) {}

    void list(const wfrest::HttpReq *req, wfrest::HttpResp *resp);
    void show(const wfrest::HttpReq *req, wfrest::HttpResp *resp);
    void create(const wfrest::HttpReq *req, wfrest::HttpResp *resp, SeriesWork *series);

    void attach(wfrest::BluePrint &bp);

private:
    OrderStore &store_;
};
