// cpprestsdk (Casablanca) v2.10.19 — class-based controller pattern (popular "micro-service" BasicController idiom).
// The listener is a member; its URI is supplied later (setEndpoint / constructor arg from another file);
// method handlers are member functions bound with std::bind or [this] lambdas in initRestOpHandlers().
//
// Expected endpoints: none in this header (registration happens in users_controller.cpp; base path comes from server_main.cpp).

#pragma once

#include <cpprest/http_listener.h>
#include <cpprest/json.h>
#include <pplx/pplxtasks.h>

#include <string>
#include <vector>

namespace svc
{
using namespace web;
using namespace web::http;
using namespace web::http::experimental::listener;

class BasicController
{
public:
    virtual ~BasicController() = default;

    void setEndpoint(const utility::string_t& value)
    {
        uri endpointURI(value);
        uri_builder endpointBuilder;
        endpointBuilder.set_scheme(endpointURI.scheme());
        endpointBuilder.set_host(endpointURI.host());
        endpointBuilder.set_port(endpointURI.port());
        endpointBuilder.set_path(endpointURI.path());
        _listener = http_listener(endpointBuilder.to_uri());
    }

    pplx::task<void> accept()
    {
        initRestOpHandlers();
        return _listener.open();
    }

    pplx::task<void> shutdown() { return _listener.close(); }

protected:
    virtual void initRestOpHandlers() = 0;

    static std::vector<utility::string_t> requestPath(const http_request& message)
    {
        return uri::split_path(uri::decode(message.relative_uri().path()));
    }

    http_listener _listener;
};

class UsersController : public BasicController
{
protected:
    void initRestOpHandlers() override;

private:
    void handleGet(http_request message);
    void handlePost(http_request message);
    void handlePut(http_request message);
    void handleDelete(http_request message);
    void handleHead(http_request message);
};

// Second shape: listener built in the constructor from a URL argument (BlackJack/CasaLens sample style).
class AdminHandler
{
public:
    explicit AdminHandler(utility::string_t url);

    pplx::task<void> open() { return m_listener.open(); }
    pplx::task<void> close() { return m_listener.close(); }

private:
    void handle_get(http_request message);
    void handle_post(http_request message);

    http_listener m_listener;
};
} // namespace svc
