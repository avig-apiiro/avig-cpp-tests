// Pistache (pistacheio/pistache) v0.4.26 / master — low-level Http::Handler (no Rest::Router).
// The handler class derives from Http::Handler, declares HTTP_PROTOTYPE(Class) and overrides
// onRequest(const Http::Request&, Http::ResponseWriter). Routing is hand-written comparisons on
// req.resource() / req.method(). There is no declarative route table, so endpoints can only be
// recovered heuristically from string comparisons inside onRequest.
//
// Expected endpoints (heuristic — derived from if/else on resource() and method()):
//   GET    /ping            -> PingHandler::onRequest
//   POST   /echo            -> PingHandler::onRequest
//   (any)  /stream          -> PingHandler::onRequest       (no method check => any method)
//   GET    /static          -> PingHandler::onRequest       (STATIC FILE via Http::serveFile)
//   GET    /assets/*        -> PingHandler::onRequest       (prefix match via rfind(..., 0); STATIC FILES)
//   (any)  /*               -> HelloHandler::onRequest      (catch-all handler, Http::listenAndServe<HelloHandler>)
// No WebSocket support exists in Pistache (upstream issues #3 / #328 closed as unsupported).

#include <pistache/endpoint.h>
#include <pistache/http.h>

#include <string>

using namespace Pistache;

class PingHandler : public Http::Handler
{
public:
    HTTP_PROTOTYPE(PingHandler)

    void onRequest(const Http::Request& req, Http::ResponseWriter response) override
    {
        const auto& resource = req.resource();
        if (resource == "/ping" && req.method() == Http::Method::Get)
        {
            response.send(Http::Code::Ok, "PONG");
        }
        else if (resource == "/echo")
        {
            if (req.method() == Http::Method::Post)
            {
                response.send(Http::Code::Ok, req.body(), MIME(Text, Plain));
            }
            else
            {
                response.send(Http::Code::Method_Not_Allowed);
            }
        }
        else if (resource == "/stream")
        {
            auto stream = response.stream(Http::Code::Ok);
            stream << "chunk";
            stream << Http::ends;
        }
        else if (resource == "/static" && req.method() == Http::Method::Get)
        {
            Http::serveFile(response, "README.md");
        }
        else if (resource.rfind("/assets/", 0) == 0 && req.method() == Http::Method::Get)
        {
            Http::serveFile(response, "/srv" + resource);
        }
        else
        {
            response.send(Http::Code::Not_Found);
        }
    }

    void onTimeout(const Http::Request&, Http::ResponseWriter response) override
    {
        response.send(Http::Code::Request_Timeout, "Timeout");
    }
};

class HelloHandler : public Http::Handler
{
public:
    HTTP_PROTOTYPE(HelloHandler)

    void onRequest(const Http::Request&, Http::ResponseWriter response) override
    {
        response.send(Http::Code::Ok, "Hello World\n");
    }
};

int main(int argc, char* argv[])
{
    if (argc > 1)
    {
        // One-liner form: template argument names the handler class.
        Http::listenAndServe<HelloHandler>(Address(Ipv4::any(), Port(9081)));
        return 0;
    }

    Http::Endpoint server(Address(Ipv4::any(), Port(9080)));
    server.init(Http::Endpoint::options().threads(1));
    server.setHandler(Http::make_handler<PingHandler>());
    server.serve();
}
