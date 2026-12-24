// userver v3.3 (userver-framework/userver, tag v3.3, 2026-11-27) -- the "easy" library (libraries/easy, userver::easy).
// A separate prototype binary (its own main). Here routes ARE in code: easy generates the static config in memory.
// Each route becomes a component named "<path>-<METHODS joined by ','>" (e.g. "/kv-GET"), with
//   path: <path>   method: <METHODS>
//
// Expected endpoints:
//   GET,HEAD                      /hello        -> lambda #1 in main
//   GET,HEAD                      /hi/{user}    -> Greet (free function)
//   GET,HEAD                      /hi           -> Hi::operator() (function object)
//   GET,HEAD                      /kv           -> lambda (takes easy::PgDep)
//   POST                          /kv           -> lambda
//   PUT                           /kv           -> lambda
//   DELETE                        /kv           -> lambda   (method name is Del, not Delete)
//   PATCH                         /kv           -> lambda
//   GET,HEAD,POST,DELETE,PUT,PATCH /any         -> lambda   (Route() without method list: default set)
//   GET,HEAD,POST                 /multi        -> lambda   (Route() with explicit method list)

#include <userver/easy.hpp>

#include <string>

namespace http = userver::http;
namespace server = userver::server;
namespace easy = userver::easy;

std::string Greet(const server::http::HttpRequest& req) { return "Hello, " + req.GetPathArg("user"); }

struct Hi {
    std::string operator()(const server::http::HttpRequest& req) const { return "Hi, " + req.GetArg("name"); }
};

int main(int argc, char* argv[]) {
    easy::HttpWith<easy::PgDep>(argc, argv)
        .DefaultContentType(http::content_type::kTextPlain)
        .Port(8080)
        .Route("/hello", [](const server::http::HttpRequest&) { return "Hello world"; }, {server::http::HttpMethod::kGet})
        .Get("/hi/{user}", &Greet)
        .Get("/hi", Hi{})
        .Get("/kv", [](const server::http::HttpRequest& req, const easy::PgDep& dep) {
            auto res = dep.pg().Execute(
                userver::storages::postgres::ClusterHostType::kSlave,
                "SELECT value FROM key_value_table WHERE key=$1",
                req.GetArg("key")
            );
            return res[0][0].As<std::string>();
        })
        .Post("/kv", [](const server::http::HttpRequest&, const auto&) { return std::string{}; })
        .Put("/kv", [](const server::http::HttpRequest&) { return std::string{}; })
        .Del("/kv", [](const server::http::HttpRequest&) { return std::string{}; })
        .Patch("/kv", [](const server::http::HttpRequest&) { return std::string{}; })
        .Route("/any", [](const server::http::HttpRequest& req) { return std::string{ToString(req.GetMethod())}; })
        .Route(
            "/multi",
            [](const server::http::HttpRequest&) { return std::string{"multi"}; },
            {server::http::HttpMethod::kGet, server::http::HttpMethod::kPost}
        );
    // Routes are registered by the chain; the service actually starts in ~HttpWith() at the end of the full expression.
}
