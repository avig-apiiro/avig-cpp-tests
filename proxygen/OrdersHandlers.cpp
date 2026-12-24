// Proxygen v2026.12.14.00 - handler bodies. Second-level dispatch (method switch, regex path params, sub-paths)
// lives here, inside RequestHandler::onEOM / onRequest, not in any registration call.
//
// Expected endpoints (completing the routes started in OrdersServer.cpp):
//   ANY    /healthz                         -> HealthHandler::onEOM
//   GET    /api/v1/orders                   -> OrdersHandler::listOrders   (selected in factory via Op::List)
//   POST   /api/v1/orders                   -> OrdersHandler::createOrder  (selected in factory via Op::Create)
//   GET    /api/v1/orders/{id}              -> OrderByIdHandler::onEOM (case GET)
//   PUT    /api/v1/orders/{id}              -> OrderByIdHandler::onEOM (case PUT)
//   DELETE /api/v1/orders/{id}              -> OrderByIdHandler::onEOM (case DELETE)
//   GET    /api/v1/users/{userId}/profile   -> UsersHandler::getProfile
//   PATCH  /api/v1/users/{userId}/profile   -> UsersHandler::patchProfile
//   GET    /metrics                         -> MetricsHandler::onEOM
//   POST   /admin/reload                    -> ReloadHandler::onEOM
//   GET    /ws/events [WEBSOCKET]           -> EventsWebSocketHandler::onRequest / onBody
//   GET    /static/*  [STATIC FILES]        -> StaticFileHandler::onEOM

#include "OrdersHandlers.h"

#include <folly/FileUtil.h>
#include <proxygen/lib/utils/SafePathUtils.h>

#include <regex>

using namespace proxygen;

namespace orders {

void HealthHandler::onEOM() noexcept {
  ResponseBuilder(downstream_).status(200, "OK").body("ok").sendWithEOM();
}

void OrdersHandler::onEOM() noexcept {
  switch (op_) {
    case Op::List:
      listOrders();
      break;
    case Op::Create:
      createOrder();
      break;
  }
}

void OrdersHandler::listOrders() {
  ResponseBuilder(downstream_).status(200, "OK").header("Content-Type", "application/json").body("[]").sendWithEOM();
}

void OrdersHandler::createOrder() {
  ResponseBuilder(downstream_).status(201, "Created").body(body_.move()).sendWithEOM();
}

void OrderByIdHandler::onEOM() noexcept {
  static const std::regex kOrderId(R"(^/api/v1/orders/([0-9]+)$)");
  std::smatch match;
  const std::string& path = request_->getPath();
  if (!std::regex_match(path, match, kOrderId)) {
    ResponseBuilder(downstream_).status(404, "Not Found").sendWithEOM();
    return;
  }
  const std::string orderId = match[1];

  auto method = request_->getMethod();
  if (!method) {
    ResponseBuilder(downstream_).status(405, "Method Not Allowed").sendWithEOM();
    return;
  }
  switch (*method) {
    case HTTPMethod::GET:
      ResponseBuilder(downstream_).status(200, "OK").body("{\"id\":" + orderId + "}").sendWithEOM();
      break;
    case HTTPMethod::PUT:
      ResponseBuilder(downstream_).status(200, "OK").body(body_.move()).sendWithEOM();
      break;
    case HTTPMethod::DELETE:
      ResponseBuilder(downstream_).status(204, "No Content").sendWithEOM();
      break;
    default:
      ResponseBuilder(downstream_).status(405, "Method Not Allowed").sendWithEOM();
      break;
  }
}

void UsersHandler::onEOM() noexcept {
  // "/api/v1/users/<userId>/profile" split by hand
  folly::StringPiece rest = request_->getPathAsStringPiece();
  rest.removePrefix("/api/v1/users/");
  auto slash = rest.find('/');
  if (slash == folly::StringPiece::npos) {
    ResponseBuilder(downstream_).status(404, "Not Found").sendWithEOM();
    return;
  }
  std::string userId = rest.subpiece(0, slash).str();
  folly::StringPiece sub = rest.subpiece(slash);

  if (sub == "/profile" && request_->getMethodString() == "GET") {
    getProfile(userId);
  } else if (sub == "/profile" && request_->getMethod() == HTTPMethod::PATCH) {
    patchProfile(userId);
  } else {
    ResponseBuilder(downstream_).status(404, "Not Found").sendWithEOM();
  }
}

void UsersHandler::getProfile(const std::string& userId) {
  ResponseBuilder(downstream_).status(200, "OK").body("{\"user\":\"" + userId + "\"}").sendWithEOM();
}

void UsersHandler::patchProfile(const std::string& /*userId*/) {
  ResponseBuilder(downstream_).status(204, "No Content").sendWithEOM();
}

void MetricsHandler::onEOM() noexcept {
  ResponseBuilder(downstream_).status(200, "OK").body("requests_total 0\n").sendWithEOM();
}

void ReloadHandler::onEOM() noexcept {
  ResponseBuilder(downstream_).status(202, "Accepted").sendWithEOM();
}

void EventsWebSocketHandler::onRequest(std::unique_ptr<HTTPMessage> headers) noexcept {
  request_ = std::move(headers);
  ResponseBuilder(downstream_)
      .status(101, "Switching Protocols")
      .setEgressWebsocketHeaders()
      .header("Sec-WebSocket-Version", "13")
      .send();
}

void EventsWebSocketHandler::onBody(std::unique_ptr<folly::IOBuf> body) noexcept {
  ResponseBuilder(downstream_).body(std::move(body)).send(); // echo frames back
}

void EventsWebSocketHandler::onEOM() noexcept {
  ResponseBuilder(downstream_).sendWithEOM();
}

void StaticFileHandler::onEOM() noexcept {
  if (request_->getMethod() != HTTPMethod::GET) {
    ResponseBuilder(downstream_).status(400, "Bad method").body("Only GET is supported").sendWithEOM();
    return;
  }
  try {
    auto safePath = SafePath::getPath(relativePath_, root_);
    folly::File file(safePath);
    std::string content;
    folly::readFile(file.fd(), content);
    ResponseBuilder(downstream_).status(200, "OK").body(content).sendWithEOM();
  } catch (const std::exception&) {
    ResponseBuilder(downstream_).status(404, "Not Found").sendWithEOM();
  }
}

void AuthFilter::onRequest(std::unique_ptr<HTTPMessage> headers) noexcept {
  if (headers->getHeaders().getSingleOrEmpty(HTTP_HEADER_AUTHORIZATION).empty()) {
    ResponseBuilder(downstream_).status(401, "Unauthorized").sendWithEOM();
    return;
  }
  Filter::onRequest(std::move(headers));
}

} // namespace orders
