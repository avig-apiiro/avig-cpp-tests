// gRPC C++ (grpc/grpc v1.80, grpc++) - SYNCHRONOUS service: subclass the generated <Service>::Service and override
// one virtual method per rpc. Method name == rpc name. Each call runs on a gRPC-owned thread pool.
//
// Expected endpoints (route = /<proto package>.<proto service>/<rpc>, always HTTP/2 POST; see protos/helloworld.proto):
//   POST /helloworld.Greeter/SayHello         -> GreeterServiceImpl::SayHello          [unary]
//   POST /helloworld.Greeter/LotsOfReplies    -> GreeterServiceImpl::LotsOfReplies     [server streaming, ServerWriter]
//   POST /helloworld.Greeter/LotsOfGreetings  -> GreeterServiceImpl::LotsOfGreetings   [client streaming, ServerReader]
//   POST /helloworld.Greeter/BidiHello        -> GreeterServiceImpl::BidiHello         [bidi streaming, ServerReaderWriter]
//
// Implicit endpoints added by the library, not by user code:
//   POST /grpc.health.v1.Health/Check                                   [EnableDefaultHealthCheckService(true)]
//   POST /grpc.health.v1.Health/Watch                                   [EnableDefaultHealthCheckService(true)]
//   POST /grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo [InitProtoReflectionServerBuilderPlugin()]
//   POST /grpc.reflection.v1.ServerReflection/ServerReflectionInfo      [same plugin, gRPC >= 1.57]
//
// NOT endpoints: GreeterServiceImpl::FormatGreeting (helper, no matching rpc).

#include "helloworld.grpc.pb.h"

#include <grpcpp/ext/proto_server_reflection_plugin.h>
#include <grpcpp/grpcpp.h>
#include <grpcpp/health_check_service_interface.h>

#include <iostream>
#include <memory>
#include <string>

using grpc::Server;
using grpc::ServerBuilder;
using grpc::ServerContext;
using grpc::ServerReader;
using grpc::ServerReaderWriter;
using grpc::ServerWriter;
using grpc::Status;
using helloworld::Greeter;
using helloworld::HelloReply;
using helloworld::HelloRequest;

class GreeterServiceImpl final : public Greeter::Service {
public:
    Status SayHello(ServerContext* context, const HelloRequest* request, HelloReply* reply) override {
        reply->set_message(FormatGreeting(request->name()));
        return Status::OK;
    }

    Status LotsOfReplies(ServerContext* context, const HelloRequest* request, ServerWriter<HelloReply>* writer) override {
        for (int i = 0; i < 3; ++i) {
            HelloReply reply;
            reply.set_message(FormatGreeting(request->name()) + " #" + std::to_string(i));
            writer->Write(reply);
        }
        return Status::OK;
    }

    Status LotsOfGreetings(ServerContext* context, ServerReader<HelloRequest>* reader, HelloReply* reply) override {
        HelloRequest request;
        std::string names;
        while (reader->Read(&request)) {
            names += request.name() + " ";
        }
        reply->set_message(FormatGreeting(names));
        return Status::OK;
    }

    Status BidiHello(ServerContext* context, ServerReaderWriter<HelloReply, HelloRequest>* stream) override {
        HelloRequest request;
        while (stream->Read(&request)) {
            HelloReply reply;
            reply.set_message(FormatGreeting(request.name()));
            stream->Write(reply);
        }
        return Status::OK;
    }

private:
    static std::string FormatGreeting(const std::string& name) {
        return "Hello " + name;
    }
};

void RunServer(const std::string& address) {
    GreeterServiceImpl service;

    grpc::EnableDefaultHealthCheckService(true);
    grpc::reflection::InitProtoReflectionServerBuilderPlugin();

    ServerBuilder builder;
    builder.AddListeningPort(address, grpc::InsecureServerCredentials());
    builder.RegisterService(&service);

    std::unique_ptr<Server> server(builder.BuildAndStart());
    std::cout << "Server listening on " << address << std::endl;
    server->Wait();
}

int main() {
    RunServer("0.0.0.0:50051");
    return 0;
}
