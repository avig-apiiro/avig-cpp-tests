// asio-grpc (Tradias/asio-grpc) v2.9 - LEGACY API, removed in v3.0. agrpc::repeatedly_request takes the bound
// Request<Rpc> member function pointer as its FIRST ARGUMENT instead of a ServerRPC template argument.
// Still common in code that has not migrated to v3.
//
// Expected endpoints (see protos/orders.proto):
//   POST /shop.orders.v1.Orders/GetOrder     -> lambda in main  [unary; &AsyncService::RequestGetOrder]
//   GET  /v1/orders/{order_id}               -> lambda in main  [google.api.http on GetOrder]
//   POST /shop.orders.v1.Orders/TrackOrder   -> lambda in main  [server streaming; &AsyncService::RequestTrackOrder]

#include "orders.grpc.pb.h"

#include <agrpc/asio_grpc.hpp>
#include <boost/asio/bind_executor.hpp>
#include <grpcpp/server.h>
#include <grpcpp/server_builder.h>

namespace asio = boost::asio;

int main() {
    shop::orders::v1::Orders::AsyncService service;
    grpc::ServerBuilder builder;
    agrpc::GrpcContext grpc_context{builder.AddCompletionQueue()};
    builder.AddListeningPort("0.0.0.0:50084", grpc::InsecureServerCredentials());
    builder.RegisterService(&service);
    auto server = builder.BuildAndStart();

    agrpc::repeatedly_request(
        &shop::orders::v1::Orders::AsyncService::RequestGetOrder, service,
        asio::bind_executor(
            grpc_context,
            [](grpc::ServerContext& server_context, shop::orders::v1::OrderRequest& request,
               grpc::ServerAsyncResponseWriter<shop::orders::v1::OrderReply>& writer) -> asio::awaitable<void> {
                shop::orders::v1::OrderReply reply;
                reply.set_order_id(request.order_id());
                co_await agrpc::finish(writer, reply, grpc::Status::OK);
            }));

    agrpc::repeatedly_request(
        &shop::orders::v1::Orders::AsyncService::RequestTrackOrder, service,
        asio::bind_executor(
            grpc_context,
            [](grpc::ServerContext& server_context, shop::orders::v1::OrderRequest& request,
               grpc::ServerAsyncWriter<shop::orders::v1::OrderReply>& writer) -> asio::awaitable<void> {
                shop::orders::v1::OrderReply reply;
                reply.set_status("shipped");
                co_await agrpc::write(writer, reply);
                co_await agrpc::finish(writer, grpc::Status::OK);
            }));

    grpc_context.run();
    return 0;
}
