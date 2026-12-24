// Wt 4.15.1 (emweb/wt). Handler classes for the global (static) resources registered in main.cpp / ApiRoutes.cpp.
//
// Expected endpoints (these classes do not register themselves; the path lives at the WServer::addResource call site):
//   ANY    <path given to addResource>              -> UsersResource::handleRequest      (dispatches GET / POST by hand)
//   ANY    <path given to addResource>              -> UserResource::handleRequest       (dispatches GET / PUT / DELETE by hand)
//   ANY    <path given to addResource>              -> HealthResource::handleRequest     (no method check: answers every method)
//   WS     <path given to addResource>              -> ChatSocketResource::handleConnect (WebSocket upgrade)
//
// Wt has no per-method registration. wthttpd lets GET, HEAD, OPTIONS, POST, PUT, DELETE and PATCH through to
// WResource::handleRequest, and any method restriction is a string comparison on request.method() inside it.

#pragma once

#include <Wt/WResource.h>
#include <Wt/WServer.h>
#include <Wt/WWebSocketConnection.h>
#include <Wt/WWebSocketResource.h>
#include <Wt/Http/Request.h>
#include <Wt/Http/Response.h>

#include <memory>
#include <string>

class UsersResource : public Wt::WResource
{
public:
  ~UsersResource() override { beingDeleted(); }

protected:
  void handleRequest(const Wt::Http::Request& request, Wt::Http::Response& response) override;
};

class UserResource : public Wt::WResource
{
public:
  ~UserResource() override { beingDeleted(); }

protected:
  void handleRequest(const Wt::Http::Request& request, Wt::Http::Response& response) override;

private:
  void get(const std::string& id, Wt::Http::Response& response);
  void update(const std::string& id, const Wt::Http::Request& request, Wt::Http::Response& response);
  void remove(const std::string& id, Wt::Http::Response& response);
};

// Defined inline: the handler body is in the header.
class HealthResource : public Wt::WResource
{
public:
  ~HealthResource() override { beingDeleted(); }

protected:
  void handleRequest(const Wt::Http::Request& /*request*/, Wt::Http::Response& response) override
  {
    response.setMimeType("text/plain");
    response.out() << "ok";
  }
};

// WEBSOCKET: WWebSocketResource is NOT a WResource and has no handleRequest(); it overrides handleConnect().
// It is reachable only when wt_config.xml has <web-sockets>true</web-sockets> and the wthttp connector is used.
class ChatConnection final : public Wt::WWebSocketConnection
{
public:
  ChatConnection(Wt::WWebSocketResource* resource, Wt::AsioWrapper::asio::io_service& ioService)
    : Wt::WWebSocketConnection(resource, ioService)
  {
  }

  void handleMessage(const std::string& text) final
  {
    Wt::WWebSocketConnection::handleMessage(text);
    sendMessage("echo: " + text);
  }
};

class ChatSocketResource final : public Wt::WWebSocketResource
{
public:
  std::unique_ptr<Wt::WWebSocketConnection> handleConnect(const Wt::Http::Request& /*request*/) final
  {
    return std::make_unique<ChatConnection>(this, Wt::WServer::instance()->ioService());
  }
};

// Registration helper that takes the server by reference; defined in ApiRoutes.cpp, called from main.cpp.
void registerApiRoutes(Wt::WServer& server);
