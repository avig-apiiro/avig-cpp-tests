// Boost.Beast (Boost 1.93) - CLIENT code and other look-alikes. NONE of these are server endpoints.
// Kept as negative fixtures: they share the includes, the http::verb enumerators, string paths and
// target()/method() calls with server dispatch code.
//
// Expected endpoints: none.

#include <boost/asio/connect.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/version.hpp>
#include <string>

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;

std::string fetch_status(net::io_context& ioc, std::string const& host)
{
    tcp::resolver resolver(ioc);
    beast::tcp_stream stream(ioc);
    stream.connect(resolver.resolve(host, "80"));

    // Client request: verb + target in the constructor (upstream http_client_sync shape).
    http::request<http::string_body> req{http::verb::get, "/api/v1/status", 11};
    req.set(http::field::host, host);
    req.set(http::field::user_agent, BOOST_BEAST_VERSION_STRING);
    http::write(stream, req);

    // Setter forms: method(verb) and target(string_view) with an argument WRITE the request line.
    http::request<http::string_body> post;
    post.method(http::verb::post);
    post.target("/api/v1/orders");
    post.version(11);
    post.body() = "{}";
    post.prepare_payload();
    http::write(stream, post);

    beast::flat_buffer buffer;
    http::response<http::string_body> res;
    http::read(stream, buffer, res);

    // Outgoing-request logging/retry code compares a request it built itself.
    if (post.target() == "/api/v1/orders" && post.method() == http::verb::post)
    {
        return res.body();
    }

    beast::error_code ec;
    stream.socket().shutdown(tcp::socket::shutdown_both, ec);
    return {};
}

// Proxy / middleware: reads target() but forwards rather than handling a route.
template <class Body>
bool is_static_asset(http::request<Body> const& req)
{
    return req.target().ends_with(".css") || req.target().ends_with(".js");
}
