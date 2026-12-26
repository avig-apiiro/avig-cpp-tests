// gRPC C++ (grpc/grpc v1.80, grpc++) - ASYNC (completion queue) service: instantiate <Service>::AsyncService WITHOUT
// overriding anything, then ask for each incoming call with service->Request<Rpc>(...). The request is served by the
// code that runs after that tag comes back from the completion queue (Proceed here), so the rpc is bound at the
// Request<Rpc> CALL SITE, not by a method override. <Service>::AsyncService is a typedef of
// WithAsyncMethod_<Rpc1><WithAsyncMethod_<Rpc2><...>>. The tag's later dispatch cannot be followed statically, so the
// handler reported is the function that makes the Request<Rpc> call.
//
// Expected endpoints (see protos/helloworld.proto):
//   POST /helloworld.Greeter/SayHello        -> SayHelloCall::SayHelloCall            [unary; service_->RequestSayHello(...)]
//   POST /helloworld.Greeter/LotsOfReplies   -> LotsOfRepliesCall::LotsOfRepliesCall  [server streaming; service_->RequestLotsOfReplies(...)]
//
// Declared in the proto and marked async by AsyncService, but never requested here, so calls hang until deadline:
//   POST /helloworld.Greeter/LotsOfGreetings   (no RequestLotsOfGreetings call -> no handler)
//   POST /helloworld.Greeter/BidiHello         (no RequestBidiHello call -> no handler)

#include "helloworld.grpc.pb.h"

#include <grpcpp/grpcpp.h>

#include <memory>
#include <string>

using grpc::ServerAsyncResponseWriter;
using grpc::ServerAsyncWriter;
using grpc::ServerCompletionQueue;
using grpc::ServerContext;
using grpc::Status;
using helloworld::Greeter;
using helloworld::HelloReply;
using helloworld::HelloRequest;

class CallData {
public:
    virtual ~CallData() = default;
    virtual void Proceed(bool ok) = 0;
};

class SayHelloCall final : public CallData {
public:
    SayHelloCall(Greeter::AsyncService* service, ServerCompletionQueue* cq)
        : service_(service), cq_(cq), responder_(&context_) {
        service_->RequestSayHello(&context_, &request_, &responder_, cq_, cq_, this);
    }

    void Proceed(bool ok) override {
        if (finished_ || !ok) {
            delete this;
            return;
        }
        new SayHelloCall(service_, cq_);
        reply_.set_message("Hello " + request_.name());
        finished_ = true;
        responder_.Finish(reply_, Status::OK, this);
    }

private:
    Greeter::AsyncService* service_;
    ServerCompletionQueue* cq_;
    ServerContext context_;
    HelloRequest request_;
    HelloReply reply_;
    ServerAsyncResponseWriter<HelloReply> responder_;
    bool finished_ = false;
};

class LotsOfRepliesCall final : public CallData {
public:
    LotsOfRepliesCall(Greeter::AsyncService* service, ServerCompletionQueue* cq)
        : service_(service), cq_(cq), writer_(&context_) {
        service_->RequestLotsOfReplies(&context_, &request_, &writer_, cq_, cq_, this);
    }

    void Proceed(bool ok) override {
        if (!ok || state_ == State::kDone) {
            delete this;
            return;
        }
        if (state_ == State::kWaiting) {
            new LotsOfRepliesCall(service_, cq_);
            state_ = State::kWriting;
        }
        if (sent_ < 3) {
            reply_.set_message("Hello " + request_.name() + " #" + std::to_string(sent_++));
            writer_.Write(reply_, this);
            return;
        }
        state_ = State::kDone;
        writer_.Finish(Status::OK, this);
    }

private:
    enum class State { kWaiting, kWriting, kDone };

    Greeter::AsyncService* service_;
    ServerCompletionQueue* cq_;
    ServerContext context_;
    HelloRequest request_;
    HelloReply reply_;
    ServerAsyncWriter<HelloReply> writer_;
    State state_ = State::kWaiting;
    int sent_ = 0;
};

class AsyncGreeterServer {
public:
    void Run(const std::string& address) {
        grpc::ServerBuilder builder;
        builder.AddListeningPort(address, grpc::InsecureServerCredentials());
        builder.RegisterService(&service_);
        cq_ = builder.AddCompletionQueue();
        server_ = builder.BuildAndStart();

        new SayHelloCall(&service_, cq_.get());
        new LotsOfRepliesCall(&service_, cq_.get());

        void* tag = nullptr;
        bool ok = false;
        while (cq_->Next(&tag, &ok)) {
            static_cast<CallData*>(tag)->Proceed(ok);
        }
    }

private:
    Greeter::AsyncService service_;
    std::unique_ptr<ServerCompletionQueue> cq_;
    std::unique_ptr<grpc::Server> server_;
};

int main() {
    AsyncGreeterServer server;
    server.Run("0.0.0.0:50053");
    return 0;
}
