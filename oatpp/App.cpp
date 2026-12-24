/*
 * oat++ 1.3.0 - application wiring: components, routers, controller registration, raw
 * HttpRequestHandler routes, Swagger, a second async server, and an ApiClient (client side, NOT routes).
 *
 * Expected endpoints served by the SYNC server (port 8000, router `httpRouter`):
 *   GET     /health                     -> HealthHandler::handle                  (raw router->route(method, path, handler))
 *   POST    /hooks/{source}             -> WebhookHandler::handle                 (raw router->route(...), inside registerRawRoutes)
 *   GET     /admin/stats                -> AdminController::getStats              (prefix "/admin" comes from a variable at the call site)
 *   DELETE  /admin/cache/{region}       -> AdminController::clearCache
 *   GET     /api-docs/oas-3.0.0.json    -> oatpp::swagger::Controller::api        (library controller, default ControllerPaths)
 *   GET     /swagger/ui                 -> oatpp::swagger::Controller::getUIRoot  (library controller)
 *   GET     /swagger/{filename}         -> oatpp::swagger::Controller::getUIResource (library controller) [STATIC: swagger-ui assets]
 *   + every endpoint of UserController (UserController.hpp), all under /api/v1
 *
 * Expected endpoints served by the ASYNC server (port 8001, router `asyncRouter`):
 *   + every endpoint of ChatController (ChatController.hpp): GET /, GET /ws/chat/{roomName}/* [WEBSOCKET],
 *     POST /rooms/{roomName}/messages, GET /media/* [STATIC]
 *
 * NOT endpoints (false-positive traps in this file):
 *   - publicPaths.route("GET", "/health", true)  -> HttpRouterTemplate<bool> lookup table, not a handler
 *   - API_CALL(...) lines in UpstreamClient       -> outgoing HTTP client calls (ApiClient codegen)
 *   - AllowOptionsGlobal / AllowCorsGlobal         -> interceptors that answer OPTIONS for any path; they add no route
 */

#include "controller/UserController.hpp"
#include "controller/ChatController.hpp"
#include "dto/UserDto.hpp"

#include "oatpp-swagger/Controller.hpp"
#include "oatpp-websocket/ConnectionHandler.hpp"
#include "oatpp-websocket/AsyncConnectionHandler.hpp"

#include "oatpp/web/server/HttpConnectionHandler.hpp"
#include "oatpp/web/server/AsyncHttpConnectionHandler.hpp"
#include "oatpp/web/server/HttpRouter.hpp"
#include "oatpp/web/server/HttpRequestHandler.hpp"
#include "oatpp/web/server/interceptor/AllowCorsGlobal.hpp"
#include "oatpp/web/server/api/ApiController.hpp"
#include "oatpp/web/client/ApiClient.hpp"
#include "oatpp/web/client/HttpRequestExecutor.hpp"
#include "oatpp/network/Server.hpp"
#include "oatpp/network/tcp/server/ConnectionProvider.hpp"
#include "oatpp/network/tcp/client/ConnectionProvider.hpp"
#include "oatpp/parser/json/mapping/ObjectMapper.hpp"
#include "oatpp/core/base/Environment.hpp"
#include "oatpp/core/macro/codegen.hpp"
#include "oatpp/core/macro/component.hpp"

#include <thread>

/* ------------------------------------------------------------------------------------------------
 * Raw request handlers: subclass HttpRequestHandler and override handle(). Registered with
 * router->route("<METHOD>", "<path>", std::make_shared<Handler>()).
 * ---------------------------------------------------------------------------------------------- */

class HealthHandler : public oatpp::web::server::HttpRequestHandler {
public:
  std::shared_ptr<OutgoingResponse> handle(const std::shared_ptr<IncomingRequest>& request) override {
    return ResponseFactory::createResponse(Status::CODE_200, "OK");
  }
};

class WebhookHandler : public oatpp::web::server::HttpRequestHandler {
public:
  std::shared_ptr<OutgoingResponse> handle(const std::shared_ptr<IncomingRequest>& request) override {
    auto source = request->getPathVariable("source");
    auto body = request->readBodyToString();
    return ResponseFactory::createResponse(Status::CODE_202, source);
  }
};

/* ------------------------------------------------------------------------------------------------
 * Controller whose prefix is a constructor parameter. The route is prefix + "/stats", and the prefix is
 * only known at the construction site in registerApiControllers().
 * ---------------------------------------------------------------------------------------------- */

#include OATPP_CODEGEN_BEGIN(ApiController)

class AdminController : public oatpp::web::server::api::ApiController {
public:
  AdminController(const std::shared_ptr<ObjectMapper>& objectMapper, const oatpp::String& routerPrefix)
    : oatpp::web::server::api::ApiController(objectMapper, routerPrefix)
  {}

  ENDPOINT("GET", "/stats", getStats) {
    return createResponse(Status::CODE_200, "{\"uptime\":42}");
  }

  ENDPOINT("DELETE", "/cache/{region}", clearCache,
           PATH(String, region))
  {
    return createResponse(Status::CODE_204, "");
  }
};

#include OATPP_CODEGEN_END(ApiController)

/* ------------------------------------------------------------------------------------------------
 * Client side: ApiClient codegen. API_CALL has the same (METHOD, PATH, NAME, params...) shape as
 * ENDPOINT, but describes OUTGOING requests. These are NOT server routes.
 * ---------------------------------------------------------------------------------------------- */

#include OATPP_CODEGEN_BEGIN(ApiClient)

class UpstreamClient : public oatpp::web::client::ApiClient {

  API_CLIENT_INIT(UpstreamClient)

  API_CALL("GET", "/users/{userId}", getUser, PATH(Int64, userId))
  API_CALL("POST", "/users", createUser, BODY_DTO(Object<UserDto>, body))

};

#include OATPP_CODEGEN_END(ApiClient)

/* ------------------------------------------------------------------------------------------------
 * Components (DI). OATPP_CREATE_COMPONENT registers objects; OATPP_COMPONENT fetches them.
 * ---------------------------------------------------------------------------------------------- */

class AppComponent {
public:

  OATPP_CREATE_COMPONENT(std::shared_ptr<oatpp::data::mapping::ObjectMapper>, apiObjectMapper)([] {
    return oatpp::parser::json::mapping::ObjectMapper::createShared();
  }());

  OATPP_CREATE_COMPONENT(std::shared_ptr<oatpp::web::server::HttpRouter>, httpRouter)("sync", [] {
    return oatpp::web::server::HttpRouter::createShared();
  }());

  OATPP_CREATE_COMPONENT(std::shared_ptr<oatpp::web::server::HttpRouter>, asyncRouter)("async", [] {
    return oatpp::web::server::HttpRouter::createShared();
  }());

  OATPP_CREATE_COMPONENT(std::shared_ptr<oatpp::network::ConnectionHandler>, websocketConnectionHandler)("websocket", [] {
    return oatpp::websocket::ConnectionHandler::createShared();
  }());

  OATPP_CREATE_COMPONENT(std::shared_ptr<oatpp::network::ConnectionHandler>, asyncWebsocketConnectionHandler)("async-websocket", [] {
    return oatpp::websocket::AsyncConnectionHandler::createShared();
  }());

  OATPP_CREATE_COMPONENT(std::shared_ptr<oatpp::swagger::DocumentInfo>, swaggerDocumentInfo)([] {
    oatpp::swagger::DocumentInfo::Builder builder;
    builder
      .setTitle("Example service")
      .setVersion("1.0")
      .addServer("http://localhost:8000", "server on localhost");
    return builder.build();
  }());

  OATPP_CREATE_COMPONENT(std::shared_ptr<oatpp::swagger::Resources>, swaggerResources)([] {
    return oatpp::swagger::Resources::loadResources(OATPP_SWAGGER_RES_PATH);
  }());

};

/* ------------------------------------------------------------------------------------------------
 * Registration helpers that take the router by reference.
 * ---------------------------------------------------------------------------------------------- */

void registerRawRoutes(oatpp::web::server::HttpRouter& router) {
  router.route("POST", "/hooks/{source}", std::make_shared<WebhookHandler>());
}

oatpp::web::server::api::Endpoints registerApiControllers(const std::shared_ptr<oatpp::web::server::HttpRouter>& router,
                                                          const oatpp::String& adminPrefix)
{
  OATPP_COMPONENT(std::shared_ptr<oatpp::data::mapping::ObjectMapper>, objectMapper);

  oatpp::web::server::api::Endpoints docEndpoints;
  docEndpoints.append(router->addController(UserController::createShared())->getEndpoints());
  docEndpoints.append(router->addController(std::make_shared<AdminController>(objectMapper, adminPrefix))->getEndpoints());
  return docEndpoints;
}

void run() {

  AppComponent components;

  OATPP_COMPONENT(std::shared_ptr<oatpp::web::server::HttpRouter>, router, "sync");
  OATPP_COMPONENT(std::shared_ptr<oatpp::web::server::HttpRouter>, asyncRouter, "async");

  /* raw handler routes */
  router->route("GET", "/health", std::make_shared<HealthHandler>());
  registerRawRoutes(*router);

  /* controllers */
  const oatpp::String adminPrefix = "/admin";
  auto docEndpoints = registerApiControllers(router, adminPrefix);
  router->addController(oatpp::swagger::Controller::createShared(docEndpoints));

  asyncRouter->addController(ChatController::createShared());

  /* NOT a route: a router template used as a lookup table */
  oatpp::web::server::HttpRouterTemplate<bool> publicPaths;
  publicPaths.route("GET", "/health", true);

  /* sync server */
  auto httpConnectionHandler = oatpp::web::server::HttpConnectionHandler::createShared(router);
  httpConnectionHandler->addRequestInterceptor(std::make_shared<oatpp::web::server::interceptor::AllowOptionsGlobal>());
  httpConnectionHandler->addResponseInterceptor(std::make_shared<oatpp::web::server::interceptor::AllowCorsGlobal>());
  auto httpProvider = oatpp::network::tcp::server::ConnectionProvider::createShared({"0.0.0.0", 8000, oatpp::network::Address::IP_4});
  oatpp::network::Server httpServer(httpProvider, httpConnectionHandler);

  /* async server */
  auto asyncConnectionHandler = oatpp::web::server::AsyncHttpConnectionHandler::createShared(asyncRouter);
  auto asyncProvider = oatpp::network::tcp::server::ConnectionProvider::createShared({"0.0.0.0", 8001, oatpp::network::Address::IP_4});
  oatpp::network::Server asyncServer(asyncProvider, asyncConnectionHandler);

  std::thread asyncThread([&asyncServer] {
    asyncServer.run();
  });

  httpServer.run();
  asyncThread.join();
}

int main(int argc, const char* argv[]) {
  oatpp::base::Environment::init();
  run();
  oatpp::base::Environment::destroy();
  return 0;
}
