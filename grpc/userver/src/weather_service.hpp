// userver v3.3 (ugrpc) - service class derived from the generated <Service>Base; declared here, defined in
// weather_service.cpp. A separate component owns the service and registers it.

#pragma once

#include <string>
#include <string_view>

#include <userver/components/component_fwd.hpp>
#include <userver/ugrpc/server/service_component_base.hpp>
#include <userver/utest/using_namespace_userver.hpp>

#include <weather/weather.usrv.pb.hpp>

namespace weather {

class WeatherService final : public api::v1::WeatherServiceBase {
public:
    explicit WeatherService(std::string units);

    GetForecastResult GetForecast(CallContext& context, api::v1::ForecastRequest&& request) override;

    StreamForecastResult StreamForecast(CallContext& context, api::v1::ForecastRequest&& request,
                                        StreamForecastWriter& writer) override;

    UploadReadingsResult UploadReadings(CallContext& context, UploadReadingsReader& reader) override;

    LiveUpdatesResult LiveUpdates(CallContext& context, LiveUpdatesReaderWriter& stream) override;

private:
    double Lookup(const std::string& city) const;

    const std::string units_;
};

class WeatherServiceComponent final : public ugrpc::server::ServiceComponentBase {
public:
    static constexpr std::string_view kName = "weather-service";

    WeatherServiceComponent(const components::ComponentConfig& config, const components::ComponentContext& context);

    static yaml_config::Schema GetStaticConfigSchema();

private:
    WeatherService service_;
};

}  // namespace weather
