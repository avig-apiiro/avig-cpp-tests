// cpprestsdk (Casablanca) v2.10.19 — server side, web::http::experimental::listener::http_listener
//
// There is NO route table in cpprestsdk. A "route" is:
//   (listener URI path prefix) + (HTTP method passed to support())  -> handler
// and any finer path selection is hand-written inside the handler on message.relative_uri().
// The listener answers every path UNDER its URI path (longest segment-prefix match across listeners on one host:port).
//
// Expected endpoints (listener level — what support() registers):
//   GET     /api/v1/health/*        -> lambda (inline)                         [listener health_listener]
//   GET     /api/v1/items/*         -> handle_items_get (free function)        [listener items_listener]
//   POST    /api/v1/items/*         -> handle_items_post (free function)
//   DELETE  /api/v1/items/*         -> lambda calling handle_items_delete      (methods::DEL == "DELETE")
//   PATCH   /api/v1/items/*         -> std::function variable patch_handler
//   PURGE   /api/v1/items/*         -> lambda                                  (custom method string U("PURGE"))
//   OPTIONS /api/v1/items/*         -> built-in (auto reply with Allow header; no user handler)
//   TRACE   /api/v1/items/*         -> built-in (echo; no user handler)
//   ANY     /api/v1/echo/*          -> handle_echo (support(handler) catch-all, no method; dispatches on message.method())
//   GET     /static/*               -> serve_static (STATIC FILES — hand-written, no built-in static mount)
//   GET     /*                      -> lambda (root listener on "/", catches everything not claimed by a longer prefix)
//
// Expected endpoints (sub-routes hand-written inside handlers, recoverable only heuristically):
//   GET     /api/v1/items           -> handle_items_get        (relative path "/" or empty)
//   GET     /api/v1/items/{id}      -> handle_items_get        (split_path segment [0])
//   GET     /api/v1/items/{id}/tags -> handle_items_get        (segments [0], [1] == "tags")
//   POST    /api/v1/items           -> handle_items_post
//   DELETE  /api/v1/items/{id}      -> handle_items_delete
//   GET     /api/v1/echo/version    -> handle_echo             (message.method() == methods::GET && path == U("/version"))
//   POST    /api/v1/echo            -> handle_echo             (message.method() == methods::POST)
//   GET     /api/v1/health/live     -> lambda                  (std::regex on relative path)
//   GET     /api/v1/health/ready    -> lambda
//
// No WebSocket server exists in cpprestsdk (cpprest/ws_client.h is client-only).

#include <cpprest/http_listener.h>
#include <cpprest/json.h>
#include <cpprest/uri.h>
#include <cpprest/filestream.h>

#include <iostream>
#include <regex>
#include <string>
#include <vector>

using namespace web;
using namespace web::http;
using namespace web::http::experimental::listener;
using utility::string_t;

static void handle_items_get(http_request message)
{
    auto segments = uri::split_path(uri::decode(message.relative_uri().path()));
    if (segments.empty())
    {
        message.reply(status_codes::OK, json::value::array());
        return;
    }
    const string_t& id = segments[0];
    if (segments.size() == 2 && segments[1] == U("tags"))
    {
        message.reply(status_codes::OK, json::value::array());
        return;
    }
    json::value item = json::value::object();
    item[U("id")] = json::value::string(id);
    message.reply(status_codes::OK, item);
}

static void handle_items_post(http_request message)
{
    message.extract_json().then([message](json::value body) { message.reply(status_codes::Created, body); });
}

static void handle_items_delete(http_request message, const string_t& id)
{
    message.reply(status_codes::NoContent);
}

static void handle_echo(http_request message)
{
    const string_t path = message.relative_uri().path();
    if (message.method() == methods::GET && path == U("/version"))
    {
        message.reply(status_codes::OK, U("2.10.19"));
    }
    else if (message.method() == methods::POST)
    {
        message.extract_string().then([message](string_t body) { message.reply(status_codes::OK, body); });
    }
    else
    {
        message.reply(status_codes::NotFound);
    }
}

// STATIC FILES: cpprestsdk has no static-file mount; apps open files by path themselves.
static void serve_static(http_request message)
{
    const string_t file_name = U("www") + message.relative_uri().path();
    concurrency::streams::fstream::open_istream(file_name, std::ios::in)
        .then([message](concurrency::streams::istream is) { message.reply(status_codes::OK, is, U("text/html")); })
        .then([message](pplx::task<void> t) {
            try
            {
                t.get();
            }
            catch (...)
            {
                message.reply(status_codes::NotFound);
            }
        });
}

int main(int argc, char* argv[])
{
    // Base address is commonly built at runtime (argv / env / config) — the host:port and prefix are not literals.
    string_t port = argc > 1 ? utility::conversions::to_string_t(argv[1]) : U("8080");
    string_t base = U("http://0.0.0.0:") + port;

    // 1) uri_builder composition of the listener path
    uri_builder health_uri(base);
    health_uri.append_path(U("api/v1/health"));
    http_listener health_listener(health_uri.to_uri());

    // inline lambda handler + regex sub-routing on the relative path
    health_listener.support(methods::GET, [](http_request req) {
        static const std::regex live_or_ready("^/(live|ready)$");
        const std::string rel = utility::conversions::to_utf8string(req.relative_uri().path());
        if (std::regex_match(rel, live_or_ready))
        {
            req.reply(status_codes::OK);
        }
        else
        {
            req.reply(status_codes::NotFound);
        }
    });

    // 2) listener with config (timeout / ssl callback do not affect routes), URI from string concatenation
    http_listener_config config;
    config.set_timeout(utility::seconds(30));
    http_listener items_listener(base + U("/api/v1/items"), config);

    // free functions passed by name
    items_listener.support(methods::GET, handle_items_get);
    items_listener.support(methods::POST, &handle_items_post);
    // lambda wrapping a free function with extra args
    items_listener.support(methods::DEL, [](http_request req) {
        auto segments = uri::split_path(uri::decode(req.relative_uri().path()));
        if (segments.empty())
        {
            req.reply(status_codes::BadRequest);
            return;
        }
        handle_items_delete(req, segments[0]);
    });
    // handler stored in a std::function variable
    std::function<void(http_request)> patch_handler = [](http_request req) { req.reply(status_codes::NotImplemented); };
    items_listener.support(methods::PATCH, patch_handler);
    // custom method string (http::method is just utility::string_t)
    items_listener.support(U("PURGE"), [](http_request req) { req.reply(status_codes::OK); });

    // 3) catch-all handler: support(handler) with no method; used for methods without a specific handler
    http_listener echo_listener(uri(U("http://localhost:") + port + U("/api/v1/echo")));
    echo_listener.support(handle_echo);

    // 4) default-constructed listener assigned later (move assignment), plain U("...") literal URI
    http_listener static_listener;
    static_listener = http_listener(U("http://localhost:8080/static"));
    static_listener.support(methods::GET, serve_static);

    // 5) root listener: "/" catches every path not claimed by a longer listener prefix
    http_listener root_listener(U("http://localhost:8080/"));
    root_listener.support(methods::GET, [](http_request req) { req.reply(status_codes::NotFound, U("no route")); });

    std::vector<http_listener*> listeners{&health_listener, &items_listener, &echo_listener, &static_listener, &root_listener};
    for (auto* l : listeners)
    {
        l->open().wait();
    }

    std::cout << "Press ENTER to exit." << std::endl;
    std::string line;
    std::getline(std::cin, line);

    for (auto* l : listeners)
    {
        l->close().wait();
    }
    return 0;
}
