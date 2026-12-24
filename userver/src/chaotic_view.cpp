// userver v3.3 (userver-framework/userver, tag v3.3, 2026-11-27) -- chaotic-openapi handler VIEW implementations.
//
// In a real project each View lives in its own stub written by the generator:
//   src/handlers/greeter/getgreeting/view.{hpp,cpp}
//   src/handlers/greeter/postgreeting/view.{hpp,cpp}
//   src/handlers/greeter/v1_users_{id}_avatar/get/view.{hpp,cpp}
// They are merged here for brevity. The path and method are NOT in C++ at all: they come from api/greeter.yaml
// (via the generated config.chaotic.yaml). The generated handler.hpp (build dir, not committed) contains:
//   inline constexpr std::string_view kHandlerName = "handler-get-greeting";
//   using Handler = USERVER_NAMESPACE::chaotic::openapi::server::BaseHandler<impl::kHandlerName, void, Request, Response,
//                                                                           HandlerTag, View>;
//
// Expected endpoints:
//   GET,HEAD  /v1/greeting           -> handlers::greeter::getgreeting::View::Handle
//   POST      /v1/greeting           -> handlers::greeter::postgreeting::View::Handle
//   GET,HEAD  /v1/users/{id}/avatar  -> handlers::greeter::v1_users_id_avatar::get::View::Handle

#include <handlers/greeter/getgreeting/handler.hpp>
#include <handlers/greeter/postgreeting/handler.hpp>
#include <handlers/greeter/v1_users_{id}_avatar/get/handler.hpp>

#include <fmt/format.h>

namespace handlers::greeter::getgreeting {

Response View::Handle(Request&& request, Deps&& /*deps*/, RequestContext& /*context*/) {
    return Response200{.body = {.greeting = fmt::format("Hello, {}!", request.name.value_or("stranger"))}};
}

}  // namespace handlers::greeter::getgreeting

namespace handlers::greeter::postgreeting {

Response View::Handle(Request&& request, Deps&& /*deps*/, RequestContext& /*context*/) {
    return Response200{};
}

}  // namespace handlers::greeter::postgreeting

namespace handlers::greeter::v1_users_id_avatar::get {

Response View::Handle(Request&& request, Deps&& /*deps*/, RequestContext& /*context*/) {
    return Response200{};
}

}  // namespace handlers::greeter::v1_users_id_avatar::get
