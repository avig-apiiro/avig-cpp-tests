// asio-grpc (Tradias/asio-grpc) v3.7.0 - generic handler over grpc::AsyncGenericService. agrpc::GenericServerRPC
// accepts every method path; the handler dispatches on rpc.context().method() at run time.
//
// Expected endpoints (string literals compared against the method path; no proto binding):
//   POST /shop.orders.v1.Orders/GetOrder   -> GenericDispatcher::operator()  [literal compare]
//   POST /shop.orders.v1.Orders/Health     -> GenericDispatcher::operator()  [literal compare; no such rpc in the proto]
//   POST <any other path>                  -> GenericDispatcher::operator()  [UNIMPLEMENTED; catch-all, not an endpoint]

#include <agrpc/asio_grpc.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/spawn.hpp>
#include <grpcpp/generic/async_generic_service.h>
#include <grpcpp/server.h>
#include <grpcpp/server_builder.h>

#include <string>

namespace asio = boost::asio;

struct GenericDispatcher {
    void operator()(agrpc::GenericServerRPC& rpc, const asio::yield_context& yield) const {
        const std::string& method = rpc.context().method();
        grpc::ByteBuffer buffer;
        if (method == "/shop.orders.v1.Orders/GetOrder") {
            rpc.read(buffer, yield);
            rpc.write_and_finish(buffer, {}, grpc::Status::OK, yield);
            return;
        }
        if (method == "/shop.orders.v1.Orders/Health") {
            rpc.finish(grpc::Status::OK, yield);
            return;
        }
        rpc.finish(grpc::Status(grpc::StatusCode::UNIMPLEMENTED, method), yield);
    }
};

int main() {
    grpc::AsyncGenericService service;
    grpc::ServerBuilder builder;
    agrpc::GrpcContext grpc_context{builder.AddCompletionQueue()};
    builder.AddListeningPort("0.0.0.0:50083", grpc::InsecureServerCredentials());
    builder.RegisterAsyncGenericService(&service);
    auto server = builder.BuildAndStart();

    agrpc::register_yield_rpc_handler<agrpc::GenericServerRPC>(grpc_context, service, GenericDispatcher{},
                                                               asio::detached);
    grpc_context.run();
    return 0;
}
