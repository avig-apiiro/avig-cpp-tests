// userver v3.3 (ugrpc) - component list. gRPC services are components; ugrpc::server::MinimalComponentList() adds the
// grpc-server component that owns the listening port. Endpoints are listed in src/weather_service.cpp and
// src/alerts_component.hpp.

#include <userver/components/minimal_server_component_list.hpp>
#include <userver/congestion_control/component.hpp>
#include <userver/ugrpc/server/component_list.hpp>
#include <userver/utils/daemon_run.hpp>

#include <alerts_component.hpp>
#include <weather_service.hpp>

int main(int argc, char* argv[]) {
    const auto component_list = components::MinimalServerComponentList()
                                    .Append<congestion_control::Component>()
                                    .AppendComponentList(ugrpc::server::MinimalComponentList())
                                    .Append<weather::WeatherServiceComponent>()
                                    .Append<weather::AlertsComponent>();
    return utils::DaemonMain(argc, argv, component_list);
}
