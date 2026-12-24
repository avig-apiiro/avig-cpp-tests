// Wt 4.15.1 (emweb/wt). Handler bodies plus a registration helper that receives the WServer by reference.
// The deploy path is assumed to be "/app" (see wthttpd). Paths that start with '/' are absolute and ignore the deploy path.
//
// Expected endpoints registered here:
//   GET    /api/v1/users                  -> UsersResource::handleRequest       (request.method() == "GET")
//   POST   /api/v1/users                  -> UsersResource::handleRequest       (request.method() == "POST")
//   GET    /api/v1/users/${id}            -> UserResource::handleRequest -> UserResource::get
//   PUT    /api/v1/users/${id}            -> UserResource::handleRequest -> UserResource::update
//   DELETE /api/v1/users/${id}            -> UserResource::handleRequest -> UserResource::remove
//   ANY    /api/v1/users/${id}/avatar     -> UsersResource::handleRequest       (the same instance registered at a second path)
//   ANY    /app/health                    -> HealthResource::handleRequest      (relative path "health": deploy path prepended)
//   WS     /ws/chat                       -> ChatSocketResource::handleConnect  (WEBSOCKET)
// A path is a prefix: "/api/v1/users" also gets "/api/v1/users/x/y" when no deeper entry point matches,
// and request.pathInfo() returns the remainder.

#include "ApiResources.h"

#include <Wt/WServer.h>

#include <memory>

namespace {
const std::string ApiBase = "/api/v1";
}

void UsersResource::handleRequest(const Wt::Http::Request& request, Wt::Http::Response& response)
{
  response.setMimeType("application/json");
  if (request.method() == "GET") {
    response.out() << "[]";
  } else if (request.method() == "POST") {
    response.setStatus(201);
    response.out() << "{}";
  } else {
    response.setStatus(405);
  }
}

void UserResource::handleRequest(const Wt::Http::Request& request, Wt::Http::Response& response)
{
  const std::string id = request.urlParam("id");
  const std::string method = request.method();
  if (method == "GET") {
    get(id, response);
  } else if (method == "PUT") {
    update(id, request, response);
  } else if (method == "DELETE") {
    remove(id, response);
  } else {
    response.setStatus(405);
  }
}

void UserResource::get(const std::string& id, Wt::Http::Response& response)
{
  response.setMimeType("application/json");
  response.out() << "{\"id\":\"" << id << "\"}";
}

void UserResource::update(const std::string& id, const Wt::Http::Request& request, Wt::Http::Response& response)
{
  const std::string* name = request.getParameter("name");
  response.setMimeType("application/json");
  response.out() << "{\"id\":\"" << id << "\",\"name\":\"" << (name ? *name : "") << "\"}";
}

void UserResource::remove(const std::string& /*id*/, Wt::Http::Response& response)
{
  response.setStatus(204);
}

void registerApiRoutes(Wt::WServer& server)
{
  auto users = std::make_shared<UsersResource>();
  server.addResource(users, ApiBase + "/users");
  server.addResource(users, ApiBase + "/users/${id}/avatar");

  server.addResource(std::make_shared<UserResource>(), "/api/v1/users/${id}");

  server.addResource(std::make_shared<HealthResource>(), "health");

  // WEBSOCKET: the addResource overload taking std::shared_ptr<WWebSocketResource>.
  server.addResource(std::make_shared<ChatSocketResource>(), "/ws/chat");
}
