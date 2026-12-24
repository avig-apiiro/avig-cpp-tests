// Drogon v1.9.14 - HttpSimpleController (one handler per class) and WebSocket controllers.
//
// PATH_ADD / WS_PATH_ADD paths are absolute (no class-name prefix). The handler is always the fixed virtual
// override: asyncHandleHttpRequest (simple) or handleNewConnection/handleNewMessage/handleConnectionClosed (WS).
//
// Expected endpoints:
//   GET           /json            -> JsonCtrl::asyncHandleHttpRequest
//   GET,POST      /view            -> ViewCtrl::asyncHandleHttpRequest      (same class on two paths)
//   ANY           /view/legacy     -> ViewCtrl::asyncHandleHttpRequest      no method => all methods
//   GET,POST      /userinfo        -> UserInfoCtrl::asyncHandleHttpRequest  no PATH_ADD; mapped from main.cc
//                                                                            registerHttpSimpleController and
//   GET           /me              -> UserInfoCtrl::asyncHandleHttpRequest  config.json "simple_controllers_map"
//   WS            /chat            -> WebSocketChat (handleNewMessage etc.)                      [WEBSOCKET]
//   WS            /[^/]*           -> WebSocketChat via regex                                    [WEBSOCKET]
//   WS            /ws/notify       -> NotifyWs; mapped only from main.cc registerWebSocketController [WEBSOCKET]
//   WS            /ws/room/[a-z]+  -> NotifyWs; main.cc registerWebSocketControllerRegex          [WEBSOCKET]
//   WS            /echo            -> chat::EchoCoro (handleNewMessageCoro etc.)                 [WEBSOCKET]
//   (no namespace prefix is added for simple or WS controllers, even for chat::EchoCoro)
#pragma once

#include <drogon/HttpSimpleController.h>
#include <drogon/WebSocketController.h>

using namespace drogon;

class JsonCtrl : public drogon::HttpSimpleController<JsonCtrl>
{
  public:
    void asyncHandleHttpRequest(const HttpRequestPtr &req,
                                std::function<void(const HttpResponsePtr &)> &&callback) override
    {
        Json::Value ret;
        ret["message"] = "Hello, World!";
        callback(HttpResponse::newHttpJsonResponse(ret));
    }

    PATH_LIST_BEGIN
    PATH_ADD("/json", Get);
    PATH_LIST_END
};

class ViewCtrl : public HttpSimpleController<ViewCtrl>
{
  public:
    PATH_LIST_BEGIN
    PATH_ADD("/view", Get, Post, "LoginFilter");
    PATH_ADD("/view/legacy");
    PATH_LIST_END

    void asyncHandleHttpRequest(const HttpRequestPtr &req,
                                std::function<void(const HttpResponsePtr &)> &&callback) override;
};

// No PATH_LIST: routed only by name, from code (registerHttpSimpleController) or config (simple_controllers_map).
class UserInfoCtrl : public drogon::HttpSimpleController<UserInfoCtrl>
{
  public:
    void asyncHandleHttpRequest(const HttpRequestPtr &req,
                                std::function<void(const HttpResponsePtr &)> &&callback) override
    {
        callback(HttpResponse::newHttpResponse());
    }
};

// [WEBSOCKET]
class WebSocketChat : public drogon::WebSocketController<WebSocketChat>
{
  public:
    void handleNewMessage(const WebSocketConnectionPtr &conn,
                          std::string &&message,
                          const WebSocketMessageType &type) override
    {
        conn->send(message);
    }
    void handleNewConnection(const HttpRequestPtr &req, const WebSocketConnectionPtr &conn) override
    {
    }
    void handleConnectionClosed(const WebSocketConnectionPtr &conn) override
    {
    }

    WS_PATH_LIST_BEGIN
    WS_PATH_ADD("/chat", Get);
    WS_ADD_PATH_VIA_REGEX("/[^/]*", Get);
    WS_PATH_LIST_END
};

// [WEBSOCKET] no WS_PATH_LIST: mapped by name from main.cc.
class NotifyWs : public drogon::WebSocketController<NotifyWs>
{
  public:
    void handleNewMessage(const WebSocketConnectionPtr &, std::string &&, const WebSocketMessageType &) override
    {
    }
    void handleNewConnection(const HttpRequestPtr &, const WebSocketConnectionPtr &) override
    {
    }
    void handleConnectionClosed(const WebSocketConnectionPtr &) override
    {
    }
};

// [WEBSOCKET] coroutine variant (C++20, guarded by __cpp_impl_coroutine in the header).
namespace chat
{
class EchoCoro : public drogon::WebSocketCoroController<EchoCoro>
{
  public:
    Task<> handleNewMessageCoro(const WebSocketConnectionPtr &conn,
                                std::string &&message,
                                const WebSocketMessageType &type) override
    {
        conn->send(message);
        co_return;
    }
    Task<> handleNewConnectionCoro(const HttpRequestPtr &, const WebSocketConnectionPtr &) override
    {
        co_return;
    }
    Task<> handleConnectionClosedCoro(const WebSocketConnectionPtr &) override
    {
        co_return;
    }

    WS_CORO_PATH_LIST_BEGIN
    WS_CORO_PATH_ADD("/echo", Get);
    WS_CORO_PATH_LIST_END
};
}  // namespace chat
