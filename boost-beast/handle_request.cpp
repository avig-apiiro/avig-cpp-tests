// Boost.Beast (Boost 1.93, BOOST_BEAST_VERSION 362) - hand-written dispatch inside handle_request().
// Beast has NO router: every "route" below is an ordinary comparison on req.target() / req.method().
//
// Expected endpoints (as a human reads them):
//   GET    /health                     -> handle_request (inline branch)
//   GET    /count                      -> handle_request (if/else-if chain, method checked once up front)
//   GET    /time                       -> handle_request (if/else-if chain)
//   GET    /api/v1/items               -> list_items        (switch on verb nested inside a path check)
//   POST   /api/v1/items               -> create_item
//   HEAD   /api/v1/items               -> list_items        (fall-through case label)
//   GET    /api/v1/items/{id}          -> get_item          (prefix match + substr to pull the id)
//   PUT    /api/v1/items/{id}          -> update_item
//   DELETE /api/v1/items/{id}          -> delete_item       (note: http::verb::delete_ with underscore)
//   ANY    /echo                       -> echo              (no method check at all -> every verb)
//   POST   /login                      -> handle_request    (method + path combined in one condition)
//   GET    /search?q=...               -> search            (query string split off before comparing)
//   GET    /reports/*                  -> report_handler    (wildcard via starts_with)
//   WS     /ws                         -> websocket_session (WEBSOCKET: websocket::is_upgrade + target check)
//   GET|HEAD /*                        -> static file serving from doc_root (STATIC: path_cat(doc_root, target))

#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/asio.hpp>
#include <boost/optional.hpp>
#include <memory>
#include <string>

namespace beast = boost::beast;
namespace http = beast::http;
namespace websocket = beast::websocket;
namespace net = boost::asio;
using tcp = net::ip::tcp;

using request_t = http::request<http::string_body>;

http::message_generator list_items(request_t const& req);
http::message_generator create_item(request_t const& req);
http::message_generator get_item(request_t const& req, std::string id);
http::message_generator update_item(request_t const& req, std::string id);
http::message_generator delete_item(request_t const& req, std::string id);
http::message_generator echo(request_t const& req);
http::message_generator search(request_t const& req, beast::string_view query);
http::message_generator report_handler(request_t const& req, beast::string_view rest);
http::message_generator serve_static(beast::string_view doc_root, request_t&& req);

static http::message_generator
text_response(request_t const& req, http::status status, std::string body)
{
    http::response<http::string_body> res{status, req.version()};
    res.set(http::field::server, BOOST_BEAST_VERSION_STRING);
    res.set(http::field::content_type, "text/plain");
    res.keep_alive(req.keep_alive());
    res.body() = std::move(body);
    res.prepare_payload();
    return res;
}

template <class Body, class Allocator>
http::message_generator
handle_request(beast::string_view doc_root, http::request<Body, http::basic_fields<Allocator>>&& req)
{
    // Idiom 1: single equality, method + path in one condition.
    if (req.method() == http::verb::get && req.target() == "/health")
    {
        return text_response(req, http::status::ok, "ok");
    }

    if (req.method() == http::verb::post && req.target() == "/login")
    {
        return text_response(req, http::status::ok, "logged in");
    }

    // Idiom 2: no method check -> every HTTP verb reaches the handler.
    if (req.target() == "/echo")
    {
        return echo(req);
    }

    // Idiom 3: switch on verb nested inside a path check (method is the case label).
    if (req.target() == "/api/v1/items")
    {
        switch (req.method())
        {
        case http::verb::get:
        case http::verb::head:
            return list_items(req);
        case http::verb::post:
            return create_item(req);
        default:
            return text_response(req, http::status::method_not_allowed, "bad method");
        }
    }

    // Idiom 4: prefix match + manual extraction of a path parameter.
    beast::string_view target = req.target();
    beast::string_view const items_prefix = "/api/v1/items/";
    if (target.starts_with(items_prefix))
    {
        std::string id(target.substr(items_prefix.size()));
        if (req.method() == http::verb::get)
        {
            return get_item(req, id);
        }
        else if (req.method() == http::verb::put)
        {
            return update_item(req, id);
        }
        else if (req.method() == http::verb::delete_)
        {
            return delete_item(req, id);
        }
        return text_response(req, http::status::method_not_allowed, "bad method");
    }

    // Idiom 5: req.target() includes the query string, so code splits on '?' first.
    auto const qpos = target.find('?');
    beast::string_view path = target.substr(0, qpos);
    beast::string_view query = qpos == beast::string_view::npos ? beast::string_view{} : target.substr(qpos + 1);
    if (path == "/search" && req.method() == http::verb::get)
    {
        return search(req, query);
    }

    // Idiom 6: wildcard via starts_with / compare / rfind(…, 0).
    if (path.starts_with("/reports/"))
    {
        return report_handler(req, path.substr(9));
    }

    // Idiom 7: the upstream "small server" shape - method gate first, then an if/else-if chain on target.
    if (req.method() != http::verb::get)
    {
        return text_response(req, http::status::bad_request, "Unknown HTTP-method");
    }
    if (req.target() == "/count")
    {
        return text_response(req, http::status::ok, "42");
    }
    else if (req.target() == "/time")
    {
        return text_response(req, http::status::ok, "now");
    }

    // STATIC: catch-all file server (upstream advanced_server / http_server_async shape).
    return serve_static(doc_root, std::move(req));
}

class websocket_session : public std::enable_shared_from_this<websocket_session>
{
public:
    explicit websocket_session(tcp::socket&& socket) : ws_(std::move(socket)) {}

    template <class Body, class Allocator>
    void do_accept(http::request<Body, http::basic_fields<Allocator>> req)
    {
        ws_.async_accept(req, beast::bind_front_handler(&websocket_session::on_accept, shared_from_this()));
    }

private:
    void on_accept(beast::error_code) {}
    websocket::stream<beast::tcp_stream> ws_;
};

class http_session : public std::enable_shared_from_this<http_session>
{
public:
    http_session(tcp::socket&& socket, std::shared_ptr<std::string const> const& doc_root)
        : stream_(std::move(socket)), doc_root_(doc_root)
    {
    }

    void do_read()
    {
        parser_.emplace();
        http::async_read(stream_, buffer_, *parser_,
                         beast::bind_front_handler(&http_session::on_read, shared_from_this()));
    }

private:
    void on_read(beast::error_code ec, std::size_t)
    {
        if (ec)
        {
            return;
        }

        // WEBSOCKET: upgrade detection; the path check is optional and often absent (then every path upgrades).
        if (websocket::is_upgrade(parser_->get()) && parser_->get().target() == "/ws")
        {
            std::make_shared<websocket_session>(stream_.release_socket())->do_accept(parser_->release());
            return;
        }

        http::message_generator msg = handle_request(*doc_root_, parser_->release());
        beast::async_write(stream_, std::move(msg),
                           beast::bind_front_handler(&http_session::on_write, shared_from_this()));
    }

    void on_write(beast::error_code, std::size_t) {}

    beast::tcp_stream stream_;
    beast::flat_buffer buffer_;
    std::shared_ptr<std::string const> doc_root_;
    boost::optional<http::request_parser<http::string_body>> parser_;
};
