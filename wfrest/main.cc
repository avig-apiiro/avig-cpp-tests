// wfrest v0.9.9 (wfrest/wfrest, built on sogou/workflow v1.1.x). Main server file.
//
// Expected endpoints (METHOD path -> handler):
//   GET     /health                     -> health                      (free function, plain name)
//   HEAD    /health                     -> health                      (free function, &name)
//   GET     /hello                      -> lambda@main
//   POST    /echo                       -> lambda@main
//   PUT     /settings/{key}             -> lambda@main                 (path param {key})
//   PATCH   /settings/{key}             -> lambda@main
//   DELETE  /settings/{key}             -> lambda@main                 (+ per-route aspect AuthAspect)
//   GET     /fib                        -> lambda@main                 (compute-queue overload: 2nd arg is int queue id 1)
//   POST    /jobs                       -> lambda@main                 (SeriesHandler: 3rd param SeriesWork*)
//   GET     /multi                      -> multi_handler               (ROUTE with {"GET","POST"})
//   POST    /multi                      -> multi_handler
//   PUT     /only-put                   -> multi_handler               (ROUTE with Verb::PUT)
//   ANY     /anything                   -> multi_handler               (ROUTE with Verb::ANY: every method)
//   ANY     /preflight                  -> multi_handler               (ROUTE {"OPTIONS"}: unknown verb string maps to Verb::ANY)
//   GET     /files/{name}/raw*          -> lambda@main                 (segment-prefix wildcard "raw*")
//   GET     /public/*                   -> lambda@main                 (trailing wildcard)
//   GET     /static/*                   -> [STATIC] dir ./www/static   (Static on a directory)
//   GET     /                           -> [STATIC] file ./www/index.html (Static on a file)
//   GET     /assets/*                   -> [STATIC] dir ./www/assets   (CachedStatic on a directory)
//   (fallback) set_default_route("/") : unmatched requests are re-dispatched to "/"
//   + everything from api_routes.cc mounted under "/api/v1/" and "/admin" (see that file's header)
//
// Global aspect: LogAspect via svr.Use(...) applies to all routes (not a route).

#include <csignal>
#include <functional>
#include <string>

#include "workflow/WFFacilities.h"
#include "workflow/WFTaskFactory.h"
#include "wfrest/HttpServer.h"
#include "wfrest/Aspect.h"

#include "api_routes.h"

using namespace wfrest;

static WFFacilities::WaitGroup wait_group(1);

struct LogAspect : public Aspect
{
    bool before(const HttpReq *req, HttpResp *resp) override
    {
        fprintf(stderr, "-> %s %s\n", req->get_method(), req->current_path().c_str());
        return true;
    }

    bool after(const HttpReq *req, HttpResp *resp) override
    {
        return true;
    }
};

static void health(const HttpReq *req, HttpResp *resp)
{
    resp->String("ok");
}

static void multi_handler(const HttpReq *req, HttpResp *resp)
{
    resp->String(std::string(req->get_method()));
}

static void sig_handler(int)
{
    wait_group.done();
}

int main()
{
    signal(SIGINT, sig_handler);

    HttpServer svr;

    svr.Use(LogAspect());

    svr.GET("/health", health);
    svr.HEAD("/health", &health);

    svr.GET("/hello", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String("world\n");
    });

    svr.POST("/echo", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String(req->body());
    });

    svr.PUT("/settings/{key}", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String("set " + req->param("key"));
    });

    svr.PATCH("/settings/{key}", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String("patched " + req->param("key"));
    });

    svr.DELETE("/settings/{key}", [](const HttpReq *req, HttpResp *resp)
    {
        resp->set_status(HttpStatusNoContent);
    }, AuthAspect());

    svr.GET("/fib", 1, [](const HttpReq *req, HttpResp *resp)
    {
        int n = std::stoi(req->query("n"));
        unsigned long long a = 0, b = 1;
        for (int i = 0; i < n; i++)
        {
            b = a + b;
            a = b - a;
        }
        resp->String(std::to_string(a));
    });

    svr.POST("/jobs", [](const HttpReq *req, HttpResp *resp, SeriesWork *series)
    {
        auto *timer = WFTaskFactory::create_timer_task(1000000, [](WFTimerTask *) {});
        series->push_back(timer);
        resp->String("queued");
    });

    svr.ROUTE("/multi", multi_handler, {"GET", "POST"});
    svr.ROUTE("/only-put", multi_handler, Verb::PUT);
    svr.ROUTE("/anything", multi_handler, Verb::ANY);
    svr.ROUTE("/preflight", multi_handler, {"OPTIONS"});

    svr.GET("/files/{name}/raw*", [](const HttpReq *req, HttpResp *resp)
    {
        resp->String(req->param("name") + " / " + req->match_path());
    });

    svr.GET("/public/*", [](const HttpReq *req, HttpResp *resp)
    {
        resp->File("./www/public/" + req->match_path());
    });

    svr.Static("/static", "./www/static");
    svr.Static("/", "./www/index.html");
    svr.CachedStatic("/assets", "./www/assets");

    svr.set_default_route("/");

    BluePrint api_v1;
    register_api_v1(api_v1);
    svr.register_blueprint(api_v1, "/api/v1/");

    OrderStore store;
    OrderController orders(store);
    BluePrint admin_bp;
    orders.attach(admin_bp);
    svr.register_blueprint(admin_bp, "/admin");

    if (svr.max_connections(4000).track().start(8888) == 0)
    {
        svr.list_routes();
        wait_group.wait();
        svr.stop();
    }
    else
    {
        fprintf(stderr, "Cannot start server\n");
        return 1;
    }
    return 0;
}
