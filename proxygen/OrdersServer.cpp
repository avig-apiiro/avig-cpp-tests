// Proxygen v2026.12.14.00 (facebook/proxygen, main branch API) - HTTPServer + RequestHandlerChain + RequestHandlerFactory.
//
// Proxygen has NO routing table. The only "route" is whatever the user writes inside
// RequestHandlerFactory::onRequest(RequestHandler*, HTTPMessage*) - usually string comparisons on
// msg->getPath()/getPathAsStringPiece() and (optionally) msg->getMethod(). Every request of every method
// reaches onRequest; the "default method" is therefore ANY unless the code checks it.
//
// Expected endpoints (as a human reads the hand-written dispatch below + OrdersHandlers.cpp):
//   ANY    /healthz                          -> HealthHandler                      (factory if, exact ==, no method check)
//   GET    /api/v1/orders                    -> OrdersHandler::onEOM (listOrders)  (factory: method && path ==)
//   POST   /api/v1/orders                    -> OrdersHandler::onEOM (createOrder) (factory: method && path ==)
//   GET    /api/v1/orders/{id}               -> OrderByIdHandler (regex in handler) (factory: startsWith prefix)
//   PUT    /api/v1/orders/{id}               -> OrderByIdHandler                   (method switch inside handler)
//   DELETE /api/v1/orders/{id}               -> OrderByIdHandler                   (method switch inside handler)
//   ANY    /api/v1/users/*                   -> UsersHandler                       (factory: startsWith prefix, sub-dispatch inside)
//   GET    /api/v1/users/{userId}/profile    -> UsersHandler (sub-dispatch in handler)
//   PATCH  /api/v1/users/{userId}/profile    -> UsersHandler (sub-dispatch in handler)
//   GET    /metrics                          -> kRoutes table -> MetricsHandler    (user-built unordered_map table)
//   POST   /admin/reload                     -> kRoutes table -> ReloadHandler     (user-built unordered_map table)
//   GET    /ws/events   [WEBSOCKET upgrade]  -> EventsWebSocketHandler             (factory: path == + Upgrade header check)
//   GET    /static/*    [STATIC FILES]       -> StaticFileHandler (serves ./public/<rest>)
//   ANY    *  (fallback)                     -> proxygen::DirectResponseHandler(404)
//   (filters, not endpoints: AuthFilterFactory runs before the router for every request)

#include <folly/init/Init.h>
#include <folly/portability/GFlags.h>
#include <folly/system/HardwareConcurrency.h>
#include <proxygen/httpserver/HTTPServer.h>
#include <proxygen/httpserver/RequestHandlerFactory.h>
#include <proxygen/httpserver/filters/DirectResponseHandler.h>

#include <functional>
#include <string>
#include <unordered_map>

#include "OrdersHandlers.h"

using namespace proxygen;
using folly::SocketAddress;
using Protocol = HTTPServer::Protocol;

DEFINE_int32(http_port, 8080, "HTTP/1.1 port");
DEFINE_int32(h2_port, 8443, "HTTP/2 port");
DEFINE_string(ip, "0.0.0.0", "bind address");

namespace orders {

constexpr folly::StringPiece kApiPrefix = "/api/v1";

namespace {

// Pattern B: a user-built route table (method + path -> handler maker). Not a Proxygen API, just std containers.
using HandlerMaker = std::function<RequestHandler*()>;

const std::unordered_map<std::string, HandlerMaker>& routeTable() {
  static const std::unordered_map<std::string, HandlerMaker> kRoutes = {
      {"GET /metrics", [] { return new MetricsHandler(); }},
      {"POST /admin/reload", [] { return new ReloadHandler(); }},
  };
  return kRoutes;
}

bool isWebSocketUpgrade(const HTTPMessage& msg) {
  return msg.getHeaders().exists(HTTP_HEADER_UPGRADE) &&
         caseInsensitiveEqual(msg.getHeaders().getSingleOrEmpty(HTTP_HEADER_UPGRADE), "websocket");
}

} // namespace

// Pattern A: the canonical Proxygen "router" - a RequestHandlerFactory whose onRequest hand-dispatches.
class ApiRouterFactory : public RequestHandlerFactory {
 public:
  explicit ApiRouterFactory(std::string staticRoot) : staticRoot_(std::move(staticRoot)) {
  }

  void onServerStart(folly::EventBase* /*evb*/) noexcept override {
  }

  void onServerStop() noexcept override {
  }

  RequestHandler* onRequest(RequestHandler* /*upstream*/, HTTPMessage* msg) noexcept override {
    folly::StringPiece path = msg->getPathAsStringPiece();
    auto method = msg->getMethod(); // folly::Optional<HTTPMethod>

    if (path == "/healthz") {
      return new HealthHandler();
    }

    const std::string ordersPath = kApiPrefix.str() + "/orders";
    if (path == folly::StringPiece(ordersPath)) {
      if (method == HTTPMethod::GET) {
        return new OrdersHandler(OrdersHandler::Op::List);
      }
      if (method == HTTPMethod::POST) {
        return new OrdersHandler(OrdersHandler::Op::Create);
      }
      return new DirectResponseHandler(405, "Method Not Allowed", "");
    }
    if (path.startsWith(folly::StringPiece(ordersPath + "/"))) {
      return new OrderByIdHandler(); // GET/PUT/DELETE switched inside the handler
    }

    if (path.startsWith("/api/v1/users/")) {
      return new UsersHandler(); // sub-routes parsed inside the handler
    }

    if (path == "/ws/events" && isWebSocketUpgrade(*msg)) {
      return new EventsWebSocketHandler();
    }

    if (path.startsWith("/static/")) {
      return new StaticFileHandler(staticRoot_, path.subpiece(strlen("/static/")).str());
    }

    auto it = routeTable().find(msg->getMethodString() + " " + msg->getPath());
    if (it != routeTable().end()) {
      return it->second();
    }

    return new DirectResponseHandler(404, "Not Found", "no route");
  }

 private:
  std::string staticRoot_;
};

} // namespace orders

int main(int argc, char* argv[]) {
  const folly::Init init(&argc, &argv, true);

  std::vector<HTTPServer::IPConfig> IPs = {
      {SocketAddress(FLAGS_ip, FLAGS_http_port, true), Protocol::HTTP},
      {SocketAddress(FLAGS_ip, FLAGS_h2_port, true), Protocol::HTTP2},
  };

  HTTPServerOptions options;
  options.threads = static_cast<size_t>(folly::available_concurrency());
  options.idleTimeout = std::chrono::milliseconds(60000);
  options.shutdownOn = {SIGINT, SIGTERM};
  options.supportsConnect = true; // needed for the websocket upgrade path
  // Chain order = request flow: AuthFilterFactory wraps the handler returned by ApiRouterFactory.
  options.handlerFactories = RequestHandlerChain()
                                 .addThen<orders::AuthFilterFactory>()
                                 .addThen<orders::ApiRouterFactory>("./public")
                                 .build();

  HTTPServer server(std::move(options));
  server.bind(IPs);
  std::thread t([&]() { server.start(); });
  t.join();
  return 0;
}
