// gRPC C++ (grpc/grpc v1.80, grpc++) - GENERIC services: no generated base class and no proto binding at compile time.
// The server accepts ANY method path; the handler reads the path from the context at run time and dispatches on it.
// Used by proxies and gateways. Two APIs: grpc::CallbackGenericService (CreateReactor) and grpc::AsyncGenericService
// (RequestCall). Both are registered with dedicated builder calls, not RegisterService.
//
// Expected endpoints (route strings compared against context->method(); there is no proto service to resolve):
//   POST /helloworld.Greeter/SayHello  -> GenericRouter::CreateReactor  [CallbackGenericService, literal compare]
//   POST /Ping/Ping                    -> GenericRouter::CreateReactor  [CallbackGenericService, literal compare]
//   POST <any other path>              -> GenericRouter::CreateReactor  [answers UNIMPLEMENTED; catch-all, not an endpoint]
//   POST <any path>                    -> RunAsyncGeneric               [AsyncGenericService on port 50072; forwards everything]

#include <grpcpp/generic/async_generic_service.h>  // also declares CallbackGenericService
#include <grpcpp/grpcpp.h>

#include <memory>
#include <string>
#include <thread>

class EchoReactor : public grpc::ServerGenericBidiReactor {
public:
    EchoReactor() {
        StartRead(&buffer_);
    }

    void OnReadDone(bool ok) override {
        if (!ok) {
            Finish(grpc::Status::OK);
            return;
        }
        StartWrite(&buffer_);
    }

    void OnWriteDone(bool ok) override {
        StartRead(&buffer_);
    }

    void OnDone() override {
        delete this;
    }

private:
    grpc::ByteBuffer buffer_;
};

class RejectReactor : public grpc::ServerGenericBidiReactor {
public:
    explicit RejectReactor(const std::string& method) {
        Finish(grpc::Status(grpc::StatusCode::UNIMPLEMENTED, method));
    }

    void OnDone() override {
        delete this;
    }
};

class GenericRouter : public grpc::CallbackGenericService {
public:
    grpc::ServerGenericBidiReactor* CreateReactor(grpc::GenericCallbackServerContext* context) override {
        const std::string& method = context->method();
        if (method == "/helloworld.Greeter/SayHello") {
            return new EchoReactor();
        }
        if (method == "/Ping/Ping") {
            return new EchoReactor();
        }
        return new RejectReactor(method);
    }
};

void RunAsyncGeneric(grpc::AsyncGenericService* service, grpc::ServerCompletionQueue* cq) {
    while (true) {
        grpc::GenericServerContext context;
        grpc::GenericServerAsyncReaderWriter stream(&context);
        service->RequestCall(&context, &stream, cq, cq, &context);

        void* tag = nullptr;
        bool ok = false;
        if (!cq->Next(&tag, &ok) || !ok) {
            return;
        }
        stream.Finish(grpc::Status(grpc::StatusCode::UNAVAILABLE, "forwarding " + context.method()), &context);
        if (!cq->Next(&tag, &ok)) {
            return;
        }
    }
}

int main() {
    GenericRouter router;
    grpc::ServerBuilder callback_builder;
    callback_builder.AddListeningPort("0.0.0.0:50071", grpc::InsecureServerCredentials());
    callback_builder.RegisterCallbackGenericService(&router);
    std::unique_ptr<grpc::Server> callback_server = callback_builder.BuildAndStart();

    grpc::AsyncGenericService async_service;
    grpc::ServerBuilder async_builder;
    async_builder.AddListeningPort("0.0.0.0:50072", grpc::InsecureServerCredentials());
    async_builder.RegisterAsyncGenericService(&async_service);
    std::unique_ptr<grpc::ServerCompletionQueue> cq = async_builder.AddCompletionQueue();
    std::unique_ptr<grpc::Server> async_server = async_builder.BuildAndStart();
    std::thread async_thread([&] { RunAsyncGeneric(&async_service, cq.get()); });

    callback_server->Wait();
    async_thread.join();
    return 0;
}
