// userver v3.3 (ugrpc) - rpc handlers defined out of line as Class::Rpc. The return type is the generated
// <Rpc>Result alias, and the request is taken by rvalue reference.
//
// Expected endpoints (see proto/weather/weather.proto):
//   POST /weather.api.v1.WeatherService/GetForecast     -> weather::WeatherService::GetForecast     [unary]
//   POST /weather.api.v1.WeatherService/StreamForecast  -> weather::WeatherService::StreamForecast  [server streaming, <Rpc>Writer]
//   POST /weather.api.v1.WeatherService/UploadReadings  -> weather::WeatherService::UploadReadings  [client streaming, <Rpc>Reader]
//   POST /weather.api.v1.WeatherService/LiveUpdates     -> weather::WeatherService::LiveUpdates     [bidi streaming, <Rpc>ReaderWriter]
//
// Registration: WeatherServiceComponent calls RegisterService(service_); the component is appended in main.cpp and
// configured under `weather-service:` in configs/static_config.yaml (served on the grpc-server port).
// NOT endpoints: WeatherService::Lookup (helper), GetStaticConfigSchema.

#include <weather_service.hpp>

#include <utility>

#include <userver/components/component.hpp>
#include <userver/yaml_config/merge_schemas.hpp>

namespace weather {

WeatherService::WeatherService(std::string units) : units_(std::move(units)) {}

WeatherService::GetForecastResult WeatherService::GetForecast(CallContext& /*context*/,
                                                              api::v1::ForecastRequest&& request) {
    api::v1::Forecast forecast;
    forecast.set_city(request.city());
    forecast.set_temperature(Lookup(request.city()));
    return forecast;
}

WeatherService::StreamForecastResult WeatherService::StreamForecast(CallContext& /*context*/,
                                                                    api::v1::ForecastRequest&& request,
                                                                    StreamForecastWriter& writer) {
    for (int hour = 0; hour < 3; ++hour) {
        api::v1::Forecast forecast;
        forecast.set_city(request.city());
        forecast.set_temperature(Lookup(request.city()) + hour);
        writer.Write(std::move(forecast));
    }
    return grpc::Status::OK;
}

WeatherService::UploadReadingsResult WeatherService::UploadReadings(CallContext& /*context*/,
                                                                    UploadReadingsReader& reader) {
    api::v1::Reading reading;
    int count = 0;
    while (reader.Read(reading)) {
        ++count;
    }
    api::v1::UploadSummary summary;
    summary.set_count(count);
    return summary;
}

WeatherService::LiveUpdatesResult WeatherService::LiveUpdates(CallContext& /*context*/,
                                                              LiveUpdatesReaderWriter& stream) {
    api::v1::ForecastRequest request;
    while (stream.Read(request)) {
        api::v1::Forecast forecast;
        forecast.set_city(request.city());
        forecast.set_temperature(Lookup(request.city()));
        stream.Write(std::move(forecast));
    }
    return grpc::Status::OK;
}

double WeatherService::Lookup(const std::string& city) const {
    return units_ == "fahrenheit" ? 68.0 : 20.0;
}

WeatherServiceComponent::WeatherServiceComponent(const components::ComponentConfig& config,
                                                 const components::ComponentContext& context)
    : ugrpc::server::ServiceComponentBase(config, context), service_(config["units"].As<std::string>()) {
    RegisterService(service_);
}

yaml_config::Schema WeatherServiceComponent::GetStaticConfigSchema() {
    return yaml_config::MergeSchemas<ugrpc::server::ServiceComponentBase>(R"(
type: object
description: weather gRPC service component
additionalProperties: false
properties:
    units:
        type: string
        description: celsius or fahrenheit
)");
}

}  // namespace weather
