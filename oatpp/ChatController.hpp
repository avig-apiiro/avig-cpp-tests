/*
 * oat++ 1.3.0 - asynchronous ApiController (ENDPOINT_ASYNC + coroutines), served by an
 * AsyncHttpConnectionHandler on its own router/port (see App.cpp).
 *
 * The controller has no router prefix. In 1.3.0 ENDPOINT_ASYNC ignored m_routerPrefix anyway
 * (`info->path = PATH;`). Upstream master (1.4.0-dev, commit of 2025-09-30, PR #1064) changed it to prefix + PATH.
 *
 * Expected endpoints (method -> path -> handler; the handler is a nested coroutine class whose
 * entry point is act()):
 *   GET  /                          -> ChatController::Root::act
 *   GET  /ws/chat/{roomName}/*      -> ChatController::JoinRoom::act      [WEBSOCKET: Handshaker::serversideHandshake]
 *   POST /rooms/{roomName}/messages -> ChatController::PostMessage::act (continues in onBodyRead)
 *   GET  /media/*                   -> ChatController::Media::act         [STATIC FILES: tail wildcard + getPathTail()]
 */

#ifndef ChatController_hpp
#define ChatController_hpp

#include "oatpp-websocket/Handshaker.hpp"

#include "oatpp/web/server/api/ApiController.hpp"
#include "oatpp/network/ConnectionHandler.hpp"
#include "oatpp/core/macro/codegen.hpp"
#include "oatpp/core/macro/component.hpp"

#include OATPP_CODEGEN_BEGIN(ApiController) //<-- codegen begin

class ChatController : public oatpp::web::server::api::ApiController {
private:
  typedef ChatController __ControllerType; // lets coroutines reach members through `controller->`
private:
  OATPP_COMPONENT(std::shared_ptr<oatpp::network::ConnectionHandler>, websocketConnectionHandler, "async-websocket");
public:
  ChatController(OATPP_COMPONENT(std::shared_ptr<ObjectMapper>, objectMapper))
    : oatpp::web::server::api::ApiController(objectMapper)
  {}

  static std::shared_ptr<ChatController> createShared() {
    return std::make_shared<ChatController>();
  }

  ENDPOINT_ASYNC("GET", "/", Root) {

    ENDPOINT_ASYNC_INIT(Root)

    Action act() override {
      return _return(controller->createResponse(Status::CODE_200, "chat server"));
    }

  };

  // [WEBSOCKET]
  ENDPOINT_ASYNC("GET", "ws/chat/{roomName}/*", JoinRoom) {

    ENDPOINT_ASYNC_INIT(JoinRoom)

    Action act() override {
      auto roomName = request->getPathVariable("roomName");
      auto nickname = request->getQueryParameter("nickname");
      OATPP_ASSERT_HTTP(nickname, Status::CODE_400, "No nickname specified.");

      auto response = oatpp::websocket::Handshaker::serversideHandshake(request->getHeaders(), controller->websocketConnectionHandler);

      auto parameters = std::make_shared<oatpp::network::ConnectionHandler::ParameterMap>();
      (*parameters)["roomName"] = roomName;
      (*parameters)["nickname"] = nickname;
      response->setConnectionUpgradeParameters(parameters);

      return _return(response);
    }

  };

  ENDPOINT_ASYNC("POST", "rooms/{roomName}/messages", PostMessage) {

    ENDPOINT_ASYNC_INIT(PostMessage)

    Action act() override {
      return request->readBodyToStringAsync().callbackTo(&PostMessage::onBodyRead);
    }

    Action onBodyRead(const String& body) {
      return _return(controller->createResponse(Status::CODE_202, body));
    }

  };

  // [STATIC FILES]
  ENDPOINT_ASYNC("GET", "media/*", Media) {

    ENDPOINT_ASYNC_INIT(Media)

    Action act() override {
      auto filename = request->getPathTail();
      OATPP_ASSERT_HTTP(filename, Status::CODE_400, "Filename is empty");
      auto content = oatpp::String::loadFromFile(("/srv/media/" + filename).c_str());
      OATPP_ASSERT_HTTP(content, Status::CODE_404, "File not found");
      return _return(controller->createResponse(Status::CODE_200, content));
    }

  };

};

#include OATPP_CODEGEN_END(ApiController) //<-- codegen end

#endif /* ChatController_hpp */
