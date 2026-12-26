// asio-grpc (Tradias/asio-grpc) v3.7.0 - non-coroutine handler styles. Same binding rule as awaitable_server.cpp:
// ServerRPC<&...::Request<Rpc>> picks the rpc, the callable passed to register_*_rpc_handler is the handler.
//   register_callback_rpc_handler<RPC>: handler(RPC::Ptr, RPC::Request&), completion callbacks
//   register_yield_rpc_handler<RPC>:    handler(RPC&, RPC::Request&, const asio::yield_context&), stackful coroutine
//
// Expected endpoints (see protos/orders.proto):
//   POST /shop.orders.v1.Orders/CancelOrder  -> lambda in register_cancel_order        [callback style]
//   POST /shop.orders.v1.Orders/CancelOrder  -> lambda in register_cancel_order_yield  [yield style, second server]
//   POST /shop.orders.v1.Orders/PlaceOrder   -> lambda in register_place_order_yield   [yield style, second server]
//   GET  /v1/orders:place                    -> lambda in register_place_order_yield   [google.api.http on PlaceOrder]
//
// NOT endpoints: agrpc::ClientRPC<&Orders::Stub::PrepareAsyncGetOrder> in fetch_order is an outgoing client call.

#include "orders.grpc.pb.h"

#include <agrpc/asio_grpc.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/spawn.hpp>
#include <grpcpp/create_channel.h>
#include <grpcpp/server.h>
#include <grpcpp/server_builder.h>

#include <string>

namespace asio = boost::asio;

using OrdersService = shop::orders::v1::Orders::AsyncService;

void register_cancel_order(agrpc::GrpcContext& grpc_context, OrdersService& service) {
    using RPC = agrpc::ServerRPC<&OrdersService::RequestCancelOrder>;
    agrpc::register_callback_rpc_handler<RPC>(
        grpc_context, service,
        [](RPC::Ptr ptr, RPC::Request& request) {
            RPC::Response response;
            response.set_order_id(request.order_id());
            response.set_status("cancelled");
            auto& rpc = *ptr;
            rpc.finish(response, grpc::Status::OK, [p = std::move(ptr)](bool) {});
        },
        asio::detached);
}

void register_cancel_order_yield(agrpc::GrpcContext& grpc_context, OrdersService& service) {
    using RPC = agrpc::ServerRPC<&OrdersService::RequestCancelOrder>;
    agrpc::register_yield_rpc_handler<RPC>(
        grpc_context, service,
        [](RPC& rpc, RPC::Request& request, const asio::yield_context& yield) {
            RPC::Response response;
            response.set_order_id(request.order_id());
            response.set_status("cancelled");
            rpc.finish(response, grpc::Status::OK, yield);
        },
        asio::detached);
}

void register_place_order_yield(agrpc::GrpcContext& grpc_context, OrdersService& service) {
    using RPC = agrpc::ServerRPC<&OrdersService::RequestPlaceOrder>;
    agrpc::register_yield_rpc_handler<RPC>(
        grpc_context, service,
        [](RPC& rpc, RPC::Request& request, const asio::yield_context& yield) {
            RPC::Response response;
            response.set_status("placed");
            rpc.finish(response, grpc::Status::OK, yield);
        },
        asio::detached);
}

asio::awaitable<std::string> fetch_order(agrpc::GrpcContext& grpc_context, shop::orders::v1::Orders::Stub& stub) {
    using RPC = agrpc::ClientRPC<&shop::orders::v1::Orders::Stub::PrepareAsyncGetOrder>;
    grpc::ClientContext context;
    RPC::Request request;
    request.set_order_id("o-1");
    RPC::Response response;
    co_await RPC::request(grpc_context, stub, context, request, response, asio::use_awaitable);
    co_return response.status();
}

void run_yield_server() {
    OrdersService service;
    grpc::ServerBuilder builder;
    agrpc::GrpcContext grpc_context{builder.AddCompletionQueue()};
    builder.AddListeningPort("0.0.0.0:50082", grpc::InsecureServerCredentials());
    builder.RegisterService(&service);
    auto server = builder.BuildAndStart();
    register_cancel_order_yield(grpc_context, service);
    register_place_order_yield(grpc_context, service);
    grpc_context.run();
}
