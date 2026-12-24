// Proxygen v2026.12.14.00 - the remaining server-side entry points that can carry hand-written dispatch:
//   1. ScopedHTTPServer::start(callable)  - one callable (lambda/functor) receives EVERY request
//   2. A registration helper that fills HTTPServerOptions::handlerFactories by reference (cross-file pattern)
//   3. Low-level HTTPTransactionHandler + a "Dispatcher::getRequestHandler(HTTPMessage*)" (shape of
//      proxygen/httpserver/samples/hq/SampleHandlers.cpp), wrapped in HTTPTransactionHandlerAdaptor for HTTPServer
//   4. A factory that delegates to a std::function chosen at construction time
//
// Expected endpoints:
//   GET  /ping                 -> lambda passed to ScopedHTTPServer::start (if inside the lambda)
//   POST /echo                 -> lambda passed to ScopedHTTPServer::start
//   ANY  /                     -> TxnEchoHandler  (Dispatcher::getRequestHandler, path == "/")
//   ANY  /echo2                -> TxnEchoHandler  (Dispatcher::getRequestHandler, path == "/echo2")
//   ANY  /chunked*             -> TxnChunkedHandler (Dispatcher::getRequestHandler, startsWith)
//   ANY  /{digits}...          -> TxnRandBytesHandler (Dispatcher: path[1] is a digit - not expressible as a route)
//   ANY  /internal/debug       -> lambda inside FunctionHandlerFactory (registerRoutes)
//   ANY  * (fallback)          -> TxnNotFoundHandler

#include <folly/io/async/EventBaseManager.h>
#include <proxygen/httpserver/HTTPServer.h>
#include <proxygen/httpserver/HTTPTransactionHandlerAdaptor.h>
#include <proxygen/httpserver/RequestHandlerFactory.h>
#include <proxygen/httpserver/ResponseBuilder.h>
#include <proxygen/httpserver/ScopedHTTPServer.h>
#include <proxygen/httpserver/filters/DirectResponseHandler.h>
#include <proxygen/lib/http/session/HTTPTransaction.h>

#include <cctype>
#include <functional>

using namespace proxygen;

namespace embedded {

// ---- 1. ScopedHTTPServer with a lambda: signature (const HTTPMessage&, unique_ptr<IOBuf>, ResponseBuilder&) ----
std::unique_ptr<ScopedHTTPServer> startTestServer() {
  return ScopedHTTPServer::start(
      [](const HTTPMessage& req, std::unique_ptr<folly::IOBuf> body, ResponseBuilder& resp) {
        if (req.getPath() == "/ping" && req.getMethod() == HTTPMethod::GET) {
          resp.status(200, "OK").body("pong");
          return;
        }
        if (req.getPath() == "/echo" && req.getMethod() == HTTPMethod::POST) {
          resp.status(200, "OK").body(std::move(body));
          return;
        }
        resp.status(404, "Not Found");
      },
      /*port=*/0,
      /*numThreads=*/2);
}

// ---- 3. Low-level HTTPTransactionHandler dispatch ----
class TxnHandlerBase : public HTTPTransactionHandler {
 public:
  void setTransaction(HTTPTransaction* txn) noexcept override {
    txn_ = txn;
  }
  void detachTransaction() noexcept override {
    delete this;
  }
  void onBody(std::unique_ptr<folly::IOBuf> /*chain*/) noexcept override {
  }
  void onTrailers(std::unique_ptr<HTTPHeaders> /*trailers*/) noexcept override {
  }
  void onError(const HTTPException& /*error*/) noexcept override {
    txn_->sendAbort();
  }
  void onEgressPaused() noexcept override {
  }
  void onEgressResumed() noexcept override {
  }

 protected:
  void reply(uint16_t code, const std::string& text) {
    HTTPMessage resp;
    resp.setStatusCode(code);
    resp.setStatusMessage(text);
    txn_->sendHeaders(resp);
    txn_->sendBody(folly::IOBuf::copyBuffer(text));
    txn_->sendEOM();
  }
  HTTPTransaction* txn_{nullptr};
};

class TxnEchoHandler : public TxnHandlerBase {
 public:
  void onHeadersComplete(std::unique_ptr<HTTPMessage> /*msg*/) noexcept override {
  }
  void onEOM() noexcept override {
    reply(200, "echo");
  }
};

class TxnChunkedHandler : public TxnHandlerBase {
 public:
  void onHeadersComplete(std::unique_ptr<HTTPMessage> /*msg*/) noexcept override {
  }
  void onEOM() noexcept override {
    reply(200, "chunked");
  }
};

class TxnRandBytesHandler : public TxnHandlerBase {
 public:
  void onHeadersComplete(std::unique_ptr<HTTPMessage> /*msg*/) noexcept override {
  }
  void onEOM() noexcept override {
    reply(200, "bytes");
  }
};

class TxnNotFoundHandler : public TxnHandlerBase {
 public:
  void onHeadersComplete(std::unique_ptr<HTTPMessage> /*msg*/) noexcept override {
  }
  void onEOM() noexcept override {
    reply(404, "not found");
  }
};

class Dispatcher {
 public:
  HTTPTransactionHandler* getRequestHandler(HTTPMessage* msg) {
    auto path = msg->getPathAsStringPiece();
    if (path == "/" || path == "/echo2") {
      return new TxnEchoHandler();
    }
    if (path.startsWith("/chunked")) {
      return new TxnChunkedHandler();
    }
    if (path.size() > 1 && path[0] == '/' && std::isdigit(path[1])) {
      return new TxnRandBytesHandler();
    }
    return new TxnNotFoundHandler();
  }
};

class AdaptingFactory : public RequestHandlerFactory {
 public:
  explicit AdaptingFactory(std::function<HTTPTransactionHandler*(HTTPMessage*)> dispatchFn)
      : dispatchFn_(std::move(dispatchFn)) {
  }
  void onServerStart(folly::EventBase* /*evb*/) noexcept override {
  }
  void onServerStop() noexcept override {
  }
  RequestHandler* onRequest(RequestHandler* /*upstream*/, HTTPMessage* msg) noexcept override {
    return new HTTPTransactionHandlerAdaptor(dispatchFn_(msg));
  }

 private:
  std::function<HTTPTransactionHandler*(HTTPMessage*)> dispatchFn_;
};

// ---- 4. Factory that forwards to a std::function; the dispatch lambda lives at the registration site ----
class FunctionHandlerFactory : public RequestHandlerFactory {
 public:
  using Fn = std::function<RequestHandler*(RequestHandler*, HTTPMessage*)>;
  explicit FunctionHandlerFactory(Fn fn) : fn_(std::move(fn)) {
  }
  void onServerStart(folly::EventBase* /*evb*/) noexcept override {
  }
  void onServerStop() noexcept override {
  }
  RequestHandler* onRequest(RequestHandler* upstream, HTTPMessage* msg) noexcept override {
    return fn_(upstream, msg);
  }

 private:
  Fn fn_;
};

// ---- 2. Registration helper taking the chain by reference (often in a different file than main) ----
// HTTPServer calls the factories in REVERSE chain order: the last factory gets upstream == nullptr and must return
// the terminal handler; every earlier factory receives that handler as `upstream` and either returns it unchanged
// or wraps it in a proxygen::Filter (see proxygen/httpserver/filters/RejectConnectFilter.h). So the "router" is
// always the last addThen, and earlier factories only see the request, they do not pick a different endpoint.
void registerRoutes(RequestHandlerChain& chain, Dispatcher& dispatcher) {
  chain.addThen(std::make_unique<FunctionHandlerFactory>(
      [&dispatcher](RequestHandler* /*upstream*/, HTTPMessage* msg) -> RequestHandler* {
        if (msg->getPath() == "/internal/debug") {
          return new DirectResponseHandler(200, "OK", "debug");
        }
        return new HTTPTransactionHandlerAdaptor(dispatcher.getRequestHandler(msg));
      }));
}

void runServer(HTTPServerOptions& options) {
  Dispatcher dispatcher;
  RequestHandlerChain chain;
  registerRoutes(chain, dispatcher);
  options.handlerFactories = chain.build();

  HTTPServer server(std::move(options));
  server.bind({{folly::SocketAddress("0.0.0.0", 9090, true), HTTPServer::Protocol::HTTP}});
  server.start();
}

// Same Dispatcher wired through the dedicated adapter factory instead (as the hq sample's H2Server does).
std::vector<std::unique_ptr<RequestHandlerFactory>> buildAdaptedChain(Dispatcher& dispatcher) {
  return RequestHandlerChain()
      .addThen<AdaptingFactory>([&dispatcher](HTTPMessage* msg) { return dispatcher.getRequestHandler(msg); })
      .build();
}

} // namespace embedded
