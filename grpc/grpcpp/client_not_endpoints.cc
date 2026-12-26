// gRPC C++ (grpc/grpc v1.80, grpc++) - CLIENT stubs, mocks and look-alikes that share rpc names with protos/helloworld.proto.
// NEGATIVE example for the analyzer.
//
// Expected endpoints: NONE.
//   - Greeter::Stub / Greeter::StubInterface calls (SayHello, AsyncSayHello, PrepareAsyncSayHello, async()->SayHello,
//     LotsOfReplies, BidiHello) are outgoing calls.
//   - MockGreeterStub derives from Greeter::StubInterface (the client side), not from Greeter::Service.
//   - LocalGreeter::SayHello has the rpc's name and parameter types but no generated service base class.
//   - GreeterClient::SayHello is a client wrapper method named after the rpc.

#include "helloworld.grpc.pb.h"

#include <grpcpp/grpcpp.h>

#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>

using grpc::ClientContext;
using grpc::Status;
using helloworld::Greeter;
using helloworld::HelloReply;
using helloworld::HelloRequest;

class GreeterClient {
public:
    explicit GreeterClient(std::shared_ptr<grpc::Channel> channel) : stub_(Greeter::NewStub(channel)) {}

    std::string SayHello(const std::string& name) {
        HelloRequest request;
        request.set_name(name);
        HelloReply reply;
        ClientContext context;
        Status status = stub_->SayHello(&context, request, &reply);
        return status.ok() ? reply.message() : status.error_message();
    }

    std::string SayHelloCallback(const std::string& name) {
        HelloRequest request;
        request.set_name(name);
        HelloReply reply;
        ClientContext context;
        std::mutex mu;
        std::condition_variable cv;
        bool done = false;
        stub_->async()->SayHello(&context, &request, &reply, [&](Status) {
            std::lock_guard<std::mutex> lock(mu);
            done = true;
            cv.notify_one();
        });
        std::unique_lock<std::mutex> lock(mu);
        cv.wait(lock, [&] { return done; });
        return reply.message();
    }

    std::string SayHelloCompletionQueue(const std::string& name) {
        HelloRequest request;
        request.set_name(name);
        HelloReply reply;
        ClientContext context;
        grpc::CompletionQueue cq;
        Status status;
        auto rpc = stub_->PrepareAsyncSayHello(&context, request, &cq);
        rpc->StartCall();
        rpc->Finish(&reply, &status, reinterpret_cast<void*>(1));
        void* tag = nullptr;
        bool ok = false;
        cq.Next(&tag, &ok);
        return reply.message();
    }

    int CountReplies(const std::string& name) {
        HelloRequest request;
        request.set_name(name);
        ClientContext context;
        std::unique_ptr<grpc::ClientReader<HelloReply>> reader(stub_->LotsOfReplies(&context, request));
        HelloReply reply;
        int count = 0;
        while (reader->Read(&reply)) {
            ++count;
        }
        reader->Finish();
        return count;
    }

    void Chat() {
        ClientContext context;
        auto stream = stub_->BidiHello(&context);
        HelloRequest request;
        request.set_name("a");
        stream->Write(request);
        stream->WritesDone();
        stream->Finish();
    }

private:
    std::unique_ptr<Greeter::Stub> stub_;
};

class MockGreeterStub : public Greeter::StubInterface {
public:
    Status SayHello(ClientContext* context, const HelloRequest& request, HelloReply* response) override {
        response->set_message("mocked");
        return Status::OK;
    }

private:
    grpc::ClientAsyncResponseReaderInterface<HelloReply>* AsyncSayHelloRaw(ClientContext*, const HelloRequest&,
                                                                          grpc::CompletionQueue*) override {
        return nullptr;
    }
    grpc::ClientAsyncResponseReaderInterface<HelloReply>* PrepareAsyncSayHelloRaw(ClientContext*, const HelloRequest&,
                                                                                 grpc::CompletionQueue*) override {
        return nullptr;
    }
    grpc::ClientReaderInterface<HelloReply>* LotsOfRepliesRaw(ClientContext*, const HelloRequest&) override {
        return nullptr;
    }
    grpc::ClientAsyncReaderInterface<HelloReply>* AsyncLotsOfRepliesRaw(ClientContext*, const HelloRequest&,
                                                                       grpc::CompletionQueue*, void*) override {
        return nullptr;
    }
    grpc::ClientAsyncReaderInterface<HelloReply>* PrepareAsyncLotsOfRepliesRaw(ClientContext*, const HelloRequest&,
                                                                              grpc::CompletionQueue*) override {
        return nullptr;
    }
    grpc::ClientWriterInterface<HelloRequest>* LotsOfGreetingsRaw(ClientContext*, HelloReply*) override {
        return nullptr;
    }
    grpc::ClientAsyncWriterInterface<HelloRequest>* AsyncLotsOfGreetingsRaw(ClientContext*, HelloReply*,
                                                                           grpc::CompletionQueue*, void*) override {
        return nullptr;
    }
    grpc::ClientAsyncWriterInterface<HelloRequest>* PrepareAsyncLotsOfGreetingsRaw(ClientContext*, HelloReply*,
                                                                                  grpc::CompletionQueue*) override {
        return nullptr;
    }
    grpc::ClientReaderWriterInterface<HelloRequest, HelloReply>* BidiHelloRaw(ClientContext*) override {
        return nullptr;
    }
    grpc::ClientAsyncReaderWriterInterface<HelloRequest, HelloReply>* AsyncBidiHelloRaw(ClientContext*,
                                                                                       grpc::CompletionQueue*,
                                                                                       void*) override {
        return nullptr;
    }
    grpc::ClientAsyncReaderWriterInterface<HelloRequest, HelloReply>* PrepareAsyncBidiHelloRaw(
        ClientContext*, grpc::CompletionQueue*) override {
        return nullptr;
    }
};

class LocalGreeter {
public:
    Status SayHello(grpc::ServerContext* context, const HelloRequest* request, HelloReply* reply) {
        reply->set_message("local " + request->name());
        return Status::OK;
    }
};

int main() {
    GreeterClient client(grpc::CreateChannel("localhost:50051", grpc::InsecureChannelCredentials()));
    client.SayHello("world");
    MockGreeterStub mock;
    LocalGreeter local;
    HelloReply reply;
    mock.SayHello(nullptr, HelloRequest(), &reply);
    local.SayHello(nullptr, &HelloRequest::default_instance(), &reply);
    return 0;
}
