// Proxygen v2026.12.14.00 - handler classes (proxygen::RequestHandler subclasses) and a proxygen::Filter.
//
// Expected endpoints: none are declared here. Proxygen handler classes carry no path or method;
// they are bound to URLs only by the hand-written dispatch in ApiRouterFactory::onRequest (OrdersServer.cpp)
// and by sub-dispatch inside the handler bodies (OrdersHandlers.cpp).
//   (filter, not an endpoint) AuthFilter / AuthFilterFactory -> runs before every handler
#pragma once

#include <folly/File.h>
#include <folly/io/IOBufQueue.h>
#include <proxygen/httpserver/Filters.h>
#include <proxygen/httpserver/RequestHandler.h>
#include <proxygen/httpserver/RequestHandlerFactory.h>
#include <proxygen/httpserver/ResponseBuilder.h>

#include <memory>
#include <string>

namespace orders {

// Base with the boilerplate every RequestHandler needs; concrete handlers override onEOM.
class BufferingHandler : public proxygen::RequestHandler {
 public:
  void onRequest(std::unique_ptr<proxygen::HTTPMessage> headers) noexcept override {
    request_ = std::move(headers);
  }
  void onBody(std::unique_ptr<folly::IOBuf> body) noexcept override {
    body_.append(std::move(body));
  }
  void onUpgrade(proxygen::UpgradeProtocol /*proto*/) noexcept override {
  }
  void requestComplete() noexcept override {
    delete this;
  }
  void onError(proxygen::ProxygenError /*err*/) noexcept override {
    delete this;
  }

 protected:
  std::unique_ptr<proxygen::HTTPMessage> request_;
  folly::IOBufQueue body_{folly::IOBufQueue::cacheChainLength()};
};

class HealthHandler : public BufferingHandler {
 public:
  void onEOM() noexcept override;
};

class OrdersHandler : public BufferingHandler {
 public:
  enum class Op { List, Create };
  explicit OrdersHandler(Op op) : op_(op) {
  }
  void onEOM() noexcept override;

 private:
  void listOrders();
  void createOrder();
  Op op_;
};

class OrderByIdHandler : public BufferingHandler {
 public:
  void onEOM() noexcept override;
};

class UsersHandler : public BufferingHandler {
 public:
  void onEOM() noexcept override;

 private:
  void getProfile(const std::string& userId);
  void patchProfile(const std::string& userId);
};

class MetricsHandler : public BufferingHandler {
 public:
  void onEOM() noexcept override;
};

class ReloadHandler : public BufferingHandler {
 public:
  void onEOM() noexcept override;
};

// WEBSOCKET: accepted by answering 101 in onRequest; frames then arrive through onBody.
class EventsWebSocketHandler : public BufferingHandler {
 public:
  void onRequest(std::unique_ptr<proxygen::HTTPMessage> headers) noexcept override;
  void onBody(std::unique_ptr<folly::IOBuf> body) noexcept override;
  void onEOM() noexcept override;
};

// STATIC FILES: maps the remainder of the URL onto a directory.
class StaticFileHandler : public BufferingHandler {
 public:
  StaticFileHandler(std::string root, std::string relativePath)
      : root_(std::move(root)), relativePath_(std::move(relativePath)) {
  }
  void onEOM() noexcept override;

 private:
  std::string root_;
  std::string relativePath_;
};

// Filter: forwards to the upstream handler unless the request lacks credentials.
class AuthFilter : public proxygen::Filter {
 public:
  explicit AuthFilter(proxygen::RequestHandler* upstream) : proxygen::Filter(upstream) {
  }
  void onRequest(std::unique_ptr<proxygen::HTTPMessage> headers) noexcept override;
};

class AuthFilterFactory : public proxygen::RequestHandlerFactory {
 public:
  void onServerStart(folly::EventBase* /*evb*/) noexcept override {
  }
  void onServerStop() noexcept override {
  }
  proxygen::RequestHandler* onRequest(proxygen::RequestHandler* upstream,
                                      proxygen::HTTPMessage* msg) noexcept override {
    if (msg->getPathAsStringPiece() == "/healthz") {
      return upstream; // filters may also skip themselves per path
    }
    return new AuthFilter(upstream);
  }
};

} // namespace orders
