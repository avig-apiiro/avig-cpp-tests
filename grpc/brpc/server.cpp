// Apache bRPC 1.18 - one brpc::Server port speaks baidu_std, HTTP/1.1, h2 and gRPC at once. A service is a subclass of
// the protoc-generated class (cc_generic_services = true); every rpc is a virtual method
//   void Rpc(google::protobuf::RpcController*, const Req*, Resp*, google::protobuf::Closure* done)
// registered with brpc::Server::AddService. Method name == rpc name.
//
// Expected endpoints (see echo.proto):
//   [EchoServiceImpl: AddService(&echo, SERVER_DOESNT_OWN_SERVICE), no restful mappings]
//   POST /brpcdemo.EchoService/Echo        -> EchoServiceImpl::Echo        [gRPC]
//   ANY  /brpcdemo.EchoService/Echo        -> EchoServiceImpl::Echo        [HTTP+JSON default URL /<full service>/<rpc>]
//   POST /brpcdemo.EchoService/Reverse     -> EchoServiceImpl::Reverse     [gRPC]
//   ANY  /brpcdemo.EchoService/Reverse     -> EchoServiceImpl::Reverse     [HTTP+JSON default URL]
//   [FileServiceImpl: restful mappings string; default URLs are turned OFF when mappings are given]
//   POST /brpcdemo.FileService/GetFile     -> FileServiceImpl::GetFile     [gRPC]
//   ANY  /v1/files/*                       -> FileServiceImpl::GetFile     [restful mapping, trailing wildcard]
//   POST /brpcdemo.FileService/PutFile     -> FileServiceImpl::PutFile     [gRPC]
//   ANY  /v1/upload                        -> FileServiceImpl::PutFile     [restful mapping]
//   POST /brpcdemo.FileService/ListFiles   -> FileServiceImpl::ListFiles   [gRPC; no mapping and no default URL for HTTP]
//   [MetricsServiceImpl: ServiceOptions with restful_mappings + allow_default_url = true; server owns the service]
//   POST /brpcdemo.MetricsService/Report   -> MetricsServiceImpl::Report   [gRPC]
//   ANY  /metrics/report                   -> MetricsServiceImpl::Report   [restful mapping]
//   ANY  /brpcdemo.MetricsService/Report   -> MetricsServiceImpl::Report   [HTTP+JSON default URL kept by allow_default_url]
//
// Implicit HTTP endpoints added by the library on the same port: builtin services such as /status, /vars, /flags,
// /rpcz, /connections, /health (disable with ServerOptions::has_builtin_services = false).
// NOT endpoints: EchoServiceImpl::Normalize (helper), brpc::Channel / EchoService_Stub calls in call_echo.

#include "echo.pb.h"

#include <brpc/channel.h>
#include <brpc/server.h>
#include <butil/logging.h>
#include <gflags/gflags.h>

#include <algorithm>
#include <string>

DEFINE_int32(port, 8000, "TCP port of this server");

namespace brpcdemo {

class EchoServiceImpl : public EchoService {
public:
    void Echo(google::protobuf::RpcController* cntl_base, const EchoRequest* request, EchoResponse* response,
              google::protobuf::Closure* done) override {
        brpc::ClosureGuard done_guard(done);
        response->set_message(Normalize(request->message()));
    }

    void Reverse(google::protobuf::RpcController* cntl_base, const EchoRequest* request, EchoResponse* response,
                 google::protobuf::Closure* done) override;

private:
    static std::string Normalize(const std::string& text) {
        return text.empty() ? "<empty>" : text;
    }
};

void EchoServiceImpl::Reverse(google::protobuf::RpcController* cntl_base, const EchoRequest* request,
                              EchoResponse* response, google::protobuf::Closure* done) {
    brpc::ClosureGuard done_guard(done);
    std::string reversed(request->message().rbegin(), request->message().rend());
    response->set_message(reversed);
}

class FileServiceImpl : public brpcdemo::FileService {
public:
    void GetFile(google::protobuf::RpcController* cntl_base, const FileRequest* request, FileResponse* response,
                 google::protobuf::Closure* done) override {
        brpc::ClosureGuard done_guard(done);
        auto* cntl = static_cast<brpc::Controller*>(cntl_base);
        response->set_content("contents of " + cntl->http_request().unresolved_path());
    }

    void PutFile(google::protobuf::RpcController* cntl_base, const FileRequest* request, FileResponse* response,
                 google::protobuf::Closure* done) override {
        brpc::ClosureGuard done_guard(done);
        response->add_paths(request->path());
    }

    void ListFiles(google::protobuf::RpcController* cntl_base, const FileRequest* request, FileResponse* response,
                   google::protobuf::Closure* done) override {
        brpc::ClosureGuard done_guard(done);
        response->add_paths("/");
    }
};

class MetricsServiceImpl : public MetricsService {
public:
    void Report(google::protobuf::RpcController* cntl_base, const EchoRequest* request, EchoResponse* response,
                google::protobuf::Closure* done) override {
        brpc::ClosureGuard done_guard(done);
        response->set_message("recorded");
    }
};

}  // namespace brpcdemo

std::string call_echo(const std::string& text) {
    brpc::Channel channel;
    brpc::ChannelOptions options;
    options.protocol = "h2:grpc";
    channel.Init("127.0.0.1:8000", &options);
    brpcdemo::EchoService_Stub stub(&channel);
    brpcdemo::EchoRequest request;
    request.set_message(text);
    brpcdemo::EchoResponse response;
    brpc::Controller cntl;
    stub.Echo(&cntl, &request, &response, nullptr);
    return response.message();
}

int main(int argc, char* argv[]) {
    GFLAGS_NAMESPACE::ParseCommandLineFlags(&argc, &argv, true);

    brpc::Server server;
    brpcdemo::EchoServiceImpl echo;
    brpcdemo::FileServiceImpl files;

    if (server.AddService(&echo, brpc::SERVER_DOESNT_OWN_SERVICE) != 0) {
        LOG(ERROR) << "Fail to add echo service";
        return -1;
    }

    if (server.AddService(&files, brpc::SERVER_DOESNT_OWN_SERVICE,
                          "/v1/files/* => GetFile,"
                          "/v1/upload  => PutFile") != 0) {
        LOG(ERROR) << "Fail to add file service";
        return -1;
    }

    brpc::ServiceOptions metrics_options;
    metrics_options.ownership = brpc::SERVER_OWNS_SERVICE;
    metrics_options.restful_mappings = "/metrics/report => Report";
    metrics_options.allow_default_url = true;
    if (server.AddService(new brpcdemo::MetricsServiceImpl, metrics_options) != 0) {
        LOG(ERROR) << "Fail to add metrics service";
        return -1;
    }

    brpc::ServerOptions options;
    options.idle_timeout_sec = -1;
    if (server.Start(FLAGS_port, &options) != 0) {
        LOG(ERROR) << "Fail to start server";
        return -1;
    }
    server.RunUntilAskedToQuit();
    return 0;
}
