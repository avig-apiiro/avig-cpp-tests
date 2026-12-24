// userver v3.3 (userver-framework/userver, tag v3.3, 2026-11-27)
//
// Class-based HTTP handlers. NOTHING in this file names a path or an HTTP method:
// each class only names its *component name* (kName, or a name passed to Append<T>("...")).
// The route lives in configs/static_config.yaml under components_manager.components.<component-name>.{path,method}.
//
// Expected endpoints (after joining with configs/static_config.yaml + configs/config_vars.yaml):
//   GET,HEAD,POST   /hello                      -> myservice::HelloHandler::HandleRequest           (kName "handler-hello")
//   GET,HEAD        /v1/users/{id}              -> myservice::UserHandler::HandleRequestThrow       (kName "handler-user"; path from $user-path)
//   GET,HEAD,POST   /v1/messages                -> myservice::MessagesHandler::HandleRequestJsonThrow (kName "handler-messages")
//   GET,HEAD        /v1/download/*              -> myservice::DownloadHandler::HandleStreamRequest  (kName "handler-download", streaming)
//   GET,HEAD        /chat            [WEBSOCKET] -> myservice::ChatHandler::Handle                   (kName "handler-chat")
//   PUT             /v1/items/{id}              -> myservice::ItemsHandler::HandleRequestThrow      (no kName; registered as "handler-items-put")
//   DELETE          /v1/items/{id}              -> myservice::ItemsHandler::HandleRequestThrow      (no kName; registered as "handler-items-delete")
//   (handler-disabled has load-enabled: false in YAML -> NOT an endpoint)

#include <string>
#include <vector>

#include <userver/components/component_list.hpp>
#include <userver/concurrent/variable.hpp>
#include <userver/formats/json/value_builder.hpp>
#include <userver/server/handlers/http_handler_base.hpp>
#include <userver/server/handlers/http_handler_json_base.hpp>
#include <userver/server/handlers/websocket_handler.hpp>
#include <userver/server/http/http_response_body_stream.hpp>
#include <userver/engine/task/cancel.hpp>

namespace myservice {

namespace {

// 1) Plain HttpHandlerBase, new-style HandleRequest (non-const request).
class HelloHandler final : public userver::server::handlers::HttpHandlerBase {
public:
    // `kName` is the component name in static config
    static constexpr std::string_view kName = "handler-hello";

    using HttpHandlerBase::HttpHandlerBase;

    std::string HandleRequest(userver::server::http::HttpRequest& request, userver::server::request::RequestContext&)
        const override {
        request.GetHttpResponse().SetContentType(userver::http::content_type::kTextPlain);
        return "Hello, " + request.GetArg("name") + "!\n";
    }
};

// 2) Legacy-style HandleRequestThrow (const request); path argument read with GetPathArg.
//    Explicit constructor (instead of `using HttpHandlerBase::HttpHandlerBase;`).
class UserHandler final : public userver::server::handlers::HttpHandlerBase {
public:
    static constexpr auto kName = "handler-user";  // const char* form is also accepted

    UserHandler(const userver::components::ComponentConfig& config, const userver::components::ComponentContext& context)
        : HttpHandlerBase(config, context) {}

    std::string HandleRequestThrow(
        const userver::server::http::HttpRequest& request,
        userver::server::request::RequestContext&
    ) const override {
        return "user " + request.GetPathArg("id");
    }
};

// 3) JSON handler: one class serves both GET and POST; it branches on the method at runtime.
class MessagesHandler final : public userver::server::handlers::HttpHandlerJsonBase {
public:
    static constexpr std::string_view kName{"handler-messages"};

    using HttpHandlerJsonBase::HttpHandlerJsonBase;

    Value HandleRequestJsonThrow(const HttpRequest& request, const Value& json, RequestContext&) const override {
        if (request.GetMethod() == userver::server::http::HttpMethod::kPost) {
            messages_.Lock()->push_back(json["text"].As<std::string>());
            return {};
        }
        return userver::formats::json::ValueBuilder(*messages_.Lock()).ExtractValue();
    }

private:
    mutable userver::concurrent::Variable<std::vector<std::string>> messages_;
};

// 4) Streaming handler (requires `response-body-stream: true` in YAML).
class DownloadHandler final : public userver::server::handlers::HttpHandlerBase {
public:
    static constexpr std::string_view kName = "handler-download";

    using HttpHandlerBase::HttpHandlerBase;

    void HandleStreamRequest(
        userver::server::http::HttpRequest&,
        userver::server::request::RequestContext&,
        userver::server::http::ResponseBodyStream& stream
    ) const override {
        stream.PushBodyChunk("chunk", {});
    }
};

// 5) WEBSOCKET handler: WebsocketHandlerBase derives from HttpHandlerBase; route is still YAML path/method (GET).
class ChatHandler final : public userver::server::handlers::WebsocketHandlerBase {
public:
    static constexpr std::string_view kName = "handler-chat";

    using WebsocketHandlerBase::WebsocketHandlerBase;

    void Handle(userver::websocket::WebSocketConnection& chat, userver::server::request::RequestContext&) const override {
        userver::websocket::Message message;
        while (!userver::engine::current_task::ShouldCancel()) {
            chat.Recv(message);
            if (message.close_status) {
                break;
            }
            chat.Send(message);
        }
    }
};

// 6) Handler WITHOUT kName: it must be appended with an explicit component name.
//    The same class is appended twice under two names -> two endpoints, one implementation.
class ItemsHandler final : public userver::server::handlers::HttpHandlerBase {
public:
    using HttpHandlerBase::HttpHandlerBase;

    std::string HandleRequestThrow(
        const userver::server::http::HttpRequest& request,
        userver::server::request::RequestContext&
    ) const override {
        return std::string{ToString(request.GetMethod())} + " item " + request.GetPathArg("id");
    }
};

// 7) A handler that is registered but disabled in YAML (load-enabled: false).
class DisabledHandler final : public userver::server::handlers::HttpHandlerBase {
public:
    static constexpr std::string_view kName = "handler-disabled";
    using HttpHandlerBase::HttpHandlerBase;
    std::string HandleRequestThrow(const userver::server::http::HttpRequest&, userver::server::request::RequestContext&)
        const override {
        return {};
    }
};

}  // namespace

// Cross-file registration helper: main.cpp only calls AppendApiHandlers(component_list).
void AppendApiHandlers(userver::components::ComponentList& component_list) {
    component_list.Append<HelloHandler>()
        .Append<UserHandler>()
        .Append<MessagesHandler>()
        .Append<DownloadHandler>()
        .Append<ChatHandler>()
        .Append<DisabledHandler>();

    component_list.Append<ItemsHandler>("handler-items-put");
    component_list.Append<ItemsHandler>("handler-items-delete");
}

}  // namespace myservice
