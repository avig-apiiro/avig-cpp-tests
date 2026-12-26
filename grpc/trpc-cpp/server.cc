// tRPC-Cpp v1.2.0 - application entry point. Services are registered by NAME inside TrpcApp::Initialize; the name must
// match a /server/service/name entry in trpc_cpp_fiber.yaml. Endpoints are listed in translator_service.cc.

#include <memory>
#include <string>

#include "fmt/format.h"
#include "trpc/common/trpc_app.h"

#include "translator_service.h"

namespace demo::translator {

class TranslatorServer : public ::trpc::TrpcApp {
public:
    int Initialize() override {
        const auto& config = ::trpc::TrpcConfig::GetInstance()->GetServerConfig();
        auto service = std::make_shared<TranslatorServiceImpl>();

        std::string grpc_service_name = fmt::format("{}.{}.{}.{}", "trpc", config.app, config.server, "Translator");
        RegisterService(grpc_service_name, service);

        RegisterService("trpc.demo.translator.TranslatorTrpc", service);
        return 0;
    }

    void Destroy() override {}
};

}  // namespace demo::translator

int main(int argc, char** argv) {
    demo::translator::TranslatorServer server;
    server.Main(argc, argv);
    server.Wait();
    return 0;
}
