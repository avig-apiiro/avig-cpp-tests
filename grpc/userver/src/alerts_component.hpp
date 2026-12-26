// userver v3.3 (ugrpc) - SHORT FORM: derive from the generated <Service>Base::Component
// (= ugrpc::server::impl::ServiceComponentBase<<Service>Base>) and override the rpcs directly on the component.
// No separate service class and no explicit RegisterService call.
//
// Expected endpoints (see proto/weather/weather.proto):
//   POST /weather.api.v1.AlertsService/Subscribe    -> weather::AlertsComponent::Subscribe  [unary, inline override]
//
// Declared in the proto, not overridden (generated default answers UNIMPLEMENTED):
//   POST /weather.api.v1.AlertsService/Unsubscribe

#pragma once

#include <string_view>

#include <userver/components/component_config.hpp>
#include <userver/components/component_context.hpp>
#include <userver/utest/using_namespace_userver.hpp>

#include <weather/weather.usrv.pb.hpp>

namespace weather {

class AlertsComponent final : public api::v1::AlertsServiceBase::Component {
public:
    static constexpr std::string_view kName = "alerts-service";

    AlertsComponent(const components::ComponentConfig& config, const components::ComponentContext& context)
        : api::v1::AlertsServiceBase::Component(config, context) {}

    SubscribeResult Subscribe(CallContext& /*context*/, api::v1::SubscribeRequest&& request) override {
        api::v1::SubscribeReply reply;
        reply.set_subscription_id("sub-" + request.city());
        return reply;
    }
};

}  // namespace weather
