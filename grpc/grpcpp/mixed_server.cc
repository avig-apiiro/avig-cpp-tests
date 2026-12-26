// gRPC C++ (grpc/grpc v1.80, grpc++) - less common base-class shapes. Each generated <Service> class also exposes per-rpc
// templates that switch ONE rpc to another API; they compose by nesting:
//   WithAsyncMethod_<Rpc>, WithCallbackMethod_<Rpc>, WithRawMethod_<Rpc>, WithRawCallbackMethod_<Rpc>,
//   WithGenericMethod_<Rpc>, WithStreamedUnaryMethod_<Rpc>, WithSplitStreamingMethod_<Rpc>
// and typedefs: AsyncService, CallbackService, StreamedUnaryService, SplitStreamedService, StreamedService.
// A service can be registered only once per server, so each variant below gets its own server.
//
// Expected endpoints (see protos/helloworld.proto):
//   [AliasedGreeter: base reached through a using-alias, declared as struct]
//   POST /helloworld.Greeter/SayHello         -> AliasedGreeter::SayHello
//   [HybridGreeter: one async rpc, one callback rpc, two sync rpcs, fully qualified ::helloworld base]
//   POST /helloworld.Greeter/SayHello         -> HybridGreeter::ServeSayHello        [async; RequestSayHello call site]
//   POST /helloworld.Greeter/LotsOfReplies    -> HybridGreeter::LotsOfReplies        [sync override]
//   POST /helloworld.Greeter/LotsOfGreetings  -> HybridGreeter::LotsOfGreetings      [sync override]
//   POST /helloworld.Greeter/BidiHello        -> HybridGreeter::BidiHello            [callback override]
//   [StreamedGreeter: StreamedUnaryService renames the handler]
//   POST /helloworld.Greeter/SayHello         -> StreamedGreeter::StreamedSayHello   [method name = "Streamed" + rpc name]
//   POST /helloworld.Greeter/LotsOfReplies    -> StreamedGreeter::LotsOfReplies      [sync override]
//   [RawProxyGreeter: raw callback, request/response are grpc::ByteBuffer]
//   POST /helloworld.Greeter/SayHello         -> RawProxyGreeter::SayHello
//
// Not implemented by AliasedGreeter, StreamedGreeter or RawProxyGreeter (inherited default returns UNIMPLEMENTED):
//   the remaining helloworld.Greeter rpcs on those servers.

#include "helloworld.grpc.pb.h"

#include <grpcpp/grpcpp.h>

#include <memory>
#include <string>
#include <thread>

using grpc::CallbackServerContext;
using grpc::ServerContext;
using grpc::Status;
using helloworld::Greeter;
using helloworld::HelloReply;
using helloworld::HelloRequest;

using GreeterBase = helloworld::Greeter::Service;

struct AliasedGreeter : GreeterBase {
    Status SayHello(ServerContext* context, const HelloRequest* request, HelloReply* reply) override {
        reply->set_message("Hello " + request->name());
        return Status::OK;
    }
};

class HybridGreeter final
    : public ::helloworld::Greeter::WithAsyncMethod_SayHello<
          ::helloworld::Greeter::WithCallbackMethod_BidiHello<::helloworld::Greeter::Service>> {
public:
    Status LotsOfReplies(ServerContext* context, const HelloRequest* request,
                         grpc::ServerWriter<HelloReply>* writer) override {
        HelloReply reply;
        reply.set_message("Hello " + request->name());
        writer->Write(reply);
        return Status::OK;
    }

    Status LotsOfGreetings(ServerContext* context, grpc::ServerReader<HelloRequest>* reader,
                           HelloReply* reply) override {
        HelloRequest request;
        int count = 0;
        while (reader->Read(&request)) {
            ++count;
        }
        reply->set_message("greeted " + std::to_string(count));
        return Status::OK;
    }

    grpc::ServerBidiReactor<HelloRequest, HelloReply>* BidiHello(CallbackServerContext* context) override {
        class Finisher : public grpc::ServerBidiReactor<HelloRequest, HelloReply> {
        public:
            Finisher() {
                Finish(Status::OK);
            }

            void OnDone() override {
                delete this;
            }
        };
        return new Finisher();
    }

    void ServeSayHello(grpc::ServerCompletionQueue* cq) {
        while (true) {
            ServerContext context;
            HelloRequest request;
            grpc::ServerAsyncResponseWriter<HelloReply> responder(&context);
            RequestSayHello(&context, &request, &responder, cq, cq, this);

            void* tag = nullptr;
            bool ok = false;
            if (!cq->Next(&tag, &ok) || !ok) {
                return;
            }
            HelloReply reply;
            reply.set_message("Hello " + request.name());
            responder.Finish(reply, Status::OK, this);
            if (!cq->Next(&tag, &ok)) {
                return;
            }
        }
    }
};

class StreamedGreeter final : public Greeter::StreamedUnaryService {
public:
    Status StreamedSayHello(ServerContext* context,
                            grpc::ServerUnaryStreamer<HelloRequest, HelloReply>* streamer) override {
        HelloRequest request;
        if (!streamer->Read(&request)) {
            return Status(grpc::StatusCode::INVALID_ARGUMENT, "no request");
        }
        HelloReply reply;
        reply.set_message("Hello " + request.name());
        streamer->Write(reply);
        return Status::OK;
    }

    Status LotsOfReplies(ServerContext* context, const HelloRequest* request,
                         grpc::ServerWriter<HelloReply>* writer) override {
        return Status::OK;
    }
};

class RawProxyGreeter final : public Greeter::WithRawCallbackMethod_SayHello<Greeter::Service> {
public:
    grpc::ServerUnaryReactor* SayHello(CallbackServerContext* context, const grpc::ByteBuffer* request,
                                       grpc::ByteBuffer* response) override {
        *response = *request;
        auto* reactor = context->DefaultReactor();
        reactor->Finish(Status::OK);
        return reactor;
    }
};

template <typename ServiceT>
std::unique_ptr<grpc::Server> Start(ServiceT* service, const std::string& address) {
    grpc::ServerBuilder builder;
    builder.AddListeningPort(address, grpc::InsecureServerCredentials());
    builder.RegisterService(service);
    return builder.BuildAndStart();
}

int main() {
    AliasedGreeter aliased;
    StreamedGreeter streamed;
    RawProxyGreeter raw;
    auto aliased_server = Start(&aliased, "0.0.0.0:50061");
    auto streamed_server = Start(&streamed, "0.0.0.0:50062");
    auto raw_server = Start(&raw, "0.0.0.0:50063");

    HybridGreeter hybrid;
    grpc::ServerBuilder builder;
    builder.AddListeningPort("0.0.0.0:50064", grpc::InsecureServerCredentials());
    builder.RegisterService(&hybrid);
    std::unique_ptr<grpc::ServerCompletionQueue> cq = builder.AddCompletionQueue();
    std::unique_ptr<grpc::Server> hybrid_server = builder.BuildAndStart();
    std::thread async_thread([&] { hybrid.ServeSayHello(cq.get()); });

    hybrid_server->Wait();
    async_thread.join();
    return 0;
}
