// Boost.Beast (Boost 1.93) + the Boost.URL *example* router (boostorg/url example/router/router.hpp).
// urls::router is NOT a public Boost.URL header: projects copy example/router/{router.hpp,matches.hpp,detail,impl}
// into their own tree, so the include is a quoted local path. It matches on path only; the method is checked by hand.
//
// Expected endpoints (as a human reads them; the method set comes from the hand-written gate in serve_one(),
// which admits GET, HEAD and POST for every inserted pattern - insert() itself carries no method):
//   GET|HEAD|POST /                  -> lambda (r.insert("/"))
//   GET|HEAD      /user/{name}       -> lambda ({name} = one segment, read as m[0] or m["name"])
//   POST          /user/{name}       -> update_user (verb checked inside the matched lambda)
//   GET|HEAD|POST /user              -> lambda
//   GET|HEAD|POST /public/{path+}    -> lambda (STATIC: {path+} = one-or-more segments, serves files)

#include "router.hpp"

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>
#include <boost/url/parse_path.hpp>
#include <functional>
#include <string>

namespace urls = boost::urls;
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;

struct connection
{
    explicit connection(asio::io_context& ioc) : socket(ioc) {}

    void string_reply(std::string const& body);
    void file_reply(boost::core::string_view path);
    void error_reply(http::status status, std::string const& msg);

    asio::ip::tcp::socket socket;
    http::request<http::string_body> req;
    beast::error_code ec;
};

using handler = std::function<void(connection&, urls::matches)>;

void update_user(connection& c, urls::matches const& m);

void build_routes(urls::router<handler>& r)
{
    r.insert("/", [](connection& c, urls::matches const&) { c.string_reply("Hello!"); });

    r.insert("/user/{name}", [](connection& c, urls::matches const& m) {
        if (c.req.method() == http::verb::post)
        {
            update_user(c, m);
            return;
        }
        c.string_reply("Hello, " + std::string(m["name"]));
    });

    r.insert("/user", [](connection& c, urls::matches const&) { c.string_reply("Users"); });

    r.insert("/public/{path+}", [](connection& c, urls::matches m) { c.file_reply(m["path"]); });
}

void serve_one(urls::router<handler> const& r, connection& c)
{
    urls::matches m;
    auto rpath = urls::parse_path(c.req.target());
    if (c.req.method() != http::verb::get && c.req.method() != http::verb::head &&
        c.req.method() != http::verb::post)
    {
        c.error_reply(http::status::bad_request, "Unknown HTTP-method");
    }
    else if (!rpath)
    {
        c.error_reply(http::status::bad_request, "Illegal request-target");
    }
    else if (auto h = r.find(*rpath, m))
    {
        (*h)(c, m);
    }
    else
    {
        c.error_reply(http::status::not_found, "not found");
    }
}
