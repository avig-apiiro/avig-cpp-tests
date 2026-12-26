// gRPC C++ (grpc/grpc v1.80, grpc++) - CALLBACK (reactor) service: subclass <Service>::CallbackService and override one
// method per rpc. Method name == rpc name, but the return type is a reactor instead of grpc::Status.
// <Service>::CallbackService is a typedef of WithCallbackMethod_<Rpc1><WithCallbackMethod_<Rpc2><... <Service>>>.
// (Generated code also emits ExperimentalCallbackService as an alias of CallbackService for old code.)
//
// Expected endpoints (see protos/helloworld.proto and protos/ping.proto):
//   POST /helloworld.Greeter/SayHello         -> CallbackGreeterImpl::SayHello          [unary, ServerUnaryReactor*]
//   POST /helloworld.Greeter/LotsOfReplies    -> CallbackGreeterImpl::LotsOfReplies     [server streaming, ServerWriteReactor*]
//   POST /helloworld.Greeter/LotsOfGreetings  -> CallbackGreeterImpl::LotsOfGreetings   [client streaming, ServerReadReactor*]
//   POST /helloworld.Greeter/BidiHello        -> CallbackGreeterImpl::BidiHello         [bidi streaming, ServerBidiReactor*]
//   POST /Ping/Ping                           -> PingImpl::Ping                         [unary, proto has no package]
//   POST /Ping/Echo                           -> PingImpl::Echo                         [unary, proto has no package]
//
// NOT endpoints: the reactor classes' OnWriteDone/OnReadDone/OnDone overrides (they belong to one call, not a route).

#include "helloworld.grpc.pb.h"
#include "ping.grpc.pb.h"

#include <grpcpp/grpcpp.h>

#include <memory>
#include <string>

using grpc::CallbackServerContext;
using grpc::ServerBidiReactor;
using grpc::ServerReadReactor;
using grpc::ServerUnaryReactor;
using grpc::ServerWriteReactor;
using grpc::Status;
using helloworld::HelloReply;
using helloworld::HelloRequest;

class CallbackGreeterImpl final : public helloworld::Greeter::CallbackService {
public:
    ServerUnaryReactor* SayHello(CallbackServerContext* context, const HelloRequest* request, HelloReply* reply) override {
        reply->set_message("Hello " + request->name());
        ServerUnaryReactor* reactor = context->DefaultReactor();
        reactor->Finish(Status::OK);
        return reactor;
    }

    ServerWriteReactor<HelloReply>* LotsOfReplies(CallbackServerContext* context, const HelloRequest* request) override {
        class Replier : public ServerWriteReactor<HelloReply> {
        public:
            explicit Replier(const HelloRequest* request) : name_(request->name()) {
                NextWrite();
            }

            void OnWriteDone(bool ok) override {
                if (!ok) {
                    Finish(Status(grpc::StatusCode::UNKNOWN, "write failed"));
                    return;
                }
                NextWrite();
            }

            void OnDone() override {
                delete this;
            }

        private:
            void NextWrite() {
                if (sent_ == 3) {
                    Finish(Status::OK);
                    return;
                }
                reply_.set_message("Hello " + name_ + " #" + std::to_string(sent_++));
                StartWrite(&reply_);
            }

            std::string name_;
            HelloReply reply_;
            int sent_ = 0;
        };
        return new Replier(request);
    }

    ServerReadReactor<HelloRequest>* LotsOfGreetings(CallbackServerContext* context, HelloReply* reply) override {
        class Collector : public ServerReadReactor<HelloRequest> {
        public:
            explicit Collector(HelloReply* reply) : reply_(reply) {
                StartRead(&request_);
            }

            void OnReadDone(bool ok) override {
                if (ok) {
                    names_ += request_.name() + " ";
                    StartRead(&request_);
                    return;
                }
                reply_->set_message("Hello " + names_);
                Finish(Status::OK);
            }

            void OnDone() override {
                delete this;
            }

        private:
            HelloReply* reply_;
            HelloRequest request_;
            std::string names_;
        };
        return new Collector(reply);
    }

    ServerBidiReactor<HelloRequest, HelloReply>* BidiHello(CallbackServerContext* context) override {
        class Chatter : public ServerBidiReactor<HelloRequest, HelloReply> {
        public:
            Chatter() {
                StartRead(&request_);
            }

            void OnReadDone(bool ok) override {
                if (!ok) {
                    Finish(Status::OK);
                    return;
                }
                reply_.set_message("Hello " + request_.name());
                StartWrite(&reply_);
            }

            void OnWriteDone(bool ok) override {
                StartRead(&request_);
            }

            void OnDone() override {
                delete this;
            }

        private:
            HelloRequest request_;
            HelloReply reply_;
        };
        return new Chatter();
    }
};

class PingImpl final : public Ping::CallbackService {
public:
    ServerUnaryReactor* Ping(CallbackServerContext* context, const PingRequest* request, PingReply* reply) override {
        reply->set_payload("pong");
        auto* reactor = context->DefaultReactor();
        reactor->Finish(Status::OK);
        return reactor;
    }

    ServerUnaryReactor* Echo(CallbackServerContext* context, const PingRequest* request, PingReply* reply) override {
        reply->set_payload(request->payload());
        auto* reactor = context->DefaultReactor();
        reactor->Finish(Status::OK);
        return reactor;
    }
};

int main() {
    CallbackGreeterImpl greeter;
    PingImpl ping;

    grpc::ServerBuilder builder;
    builder.AddListeningPort("0.0.0.0:50052", grpc::InsecureServerCredentials());
    builder.RegisterService(&greeter);
    builder.RegisterService(&ping);

    std::unique_ptr<grpc::Server> server = builder.BuildAndStart();
    server->Wait();
    return 0;
}
