// asio-grpc (Tradias/asio-grpc) v3.7.0 - C++20 coroutine handlers on top of grpc++'s AsyncService.
// The rpc is bound by the TEMPLATE ARGUMENT agrpc::ServerRPC<&<Service>::AsyncService::Request<Rpc>>; the handler is
// whatever callable is passed to agrpc::register_awaitable_rpc_handler<RPC>(grpc_context, service, handler, token).
// No class overrides anything.
//
// Expected endpoints (see protos/orders.proto):
//   POST /shop.orders.v1.Orders/PlaceOrder   -> lambda in main                [unary; RequestPlaceOrder]
//   GET  /v1/orders:place                    -> lambda in main                [google.api.http on PlaceOrder]
//   POST /shop.orders.v1.Orders/GetOrder     -> handle_get_order              [unary; free function]
//   GET  /v1/orders/{order_id}               -> handle_get_order              [google.api.http on GetOrder]
//   POST /shop.orders.v1.Orders/TrackOrder   -> handle_track_order            [server streaming]
//   POST /shop.orders.v1.Orders/UploadItems  -> handle_upload_items           [client streaming; handler takes no request]
//   POST /shop.orders.v1.Orders/Negotiate    -> NegotiateHandler::operator()  [bidi streaming; function object]
//
// Registered in other files: CancelOrder (other_handlers.cpp). Never registered anywhere: RefundOrder.

#include "orders.grpc.pb.h"

#include <agrpc/asio_grpc.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <grpcpp/server.h>
#include <grpcpp/server_builder.h>

#include <memory>
#include <string>

namespace asio = boost::asio;

using OrdersService = shop::orders::v1::Orders::AsyncService;

using GetOrderRPC = agrpc::ServerRPC<&OrdersService::RequestGetOrder>;
using TrackOrderRPC = agrpc::ServerRPC<&OrdersService::RequestTrackOrder>;
using UploadItemsRPC = agrpc::ServerRPC<&shop::orders::v1::Orders::AsyncService::RequestUploadItems>;
using NegotiateRPC = agrpc::ServerRPC<&OrdersService::RequestNegotiate>;

asio::awaitable<void> handle_get_order(GetOrderRPC& rpc, GetOrderRPC::Request& request) {
    GetOrderRPC::Response response;
    response.set_order_id(request.order_id());
    response.set_status("shipped");
    co_await rpc.finish(response, grpc::Status::OK, asio::use_awaitable);
}

asio::awaitable<void> handle_track_order(TrackOrderRPC& rpc, shop::orders::v1::OrderRequest& request) {
    shop::orders::v1::OrderReply update;
    update.set_order_id(request.order_id());
    for (const char* status : {"packed", "shipped", "delivered"}) {
        update.set_status(status);
        if (!co_await rpc.write(update, asio::use_awaitable)) {
            co_return;
        }
    }
    co_await rpc.finish(grpc::Status::OK, asio::use_awaitable);
}

asio::awaitable<void> handle_upload_items(UploadItemsRPC& rpc) {
    shop::orders::v1::OrderRequest item;
    int count = 0;
    while (co_await rpc.read(item, asio::use_awaitable)) {
        ++count;
    }
    shop::orders::v1::OrderReply reply;
    reply.set_status(std::to_string(count) + " items");
    co_await rpc.finish(reply, grpc::Status::OK, asio::use_awaitable);
}

struct NegotiateHandler {
    asio::awaitable<void> operator()(NegotiateRPC& rpc) const {
        NegotiateRPC::Request offer;
        while (co_await rpc.read(offer, asio::use_awaitable)) {
            NegotiateRPC::Response counter;
            counter.set_order_id(offer.order_id());
            counter.set_status("countered");
            if (!co_await rpc.write(counter, asio::use_awaitable)) {
                co_return;
            }
        }
        co_await rpc.finish(grpc::Status::OK, asio::use_awaitable);
    }
};

void register_cancel_order(agrpc::GrpcContext& grpc_context, OrdersService& service);

int main() {
    OrdersService service;
    grpc::ServerBuilder builder;
    agrpc::GrpcContext grpc_context{builder.AddCompletionQueue()};
    builder.AddListeningPort("0.0.0.0:50081", grpc::InsecureServerCredentials());
    builder.RegisterService(&service);
    std::unique_ptr<grpc::Server> server = builder.BuildAndStart();

    using PlaceOrderRPC = agrpc::ServerRPC<&OrdersService::RequestPlaceOrder>;
    agrpc::register_awaitable_rpc_handler<PlaceOrderRPC>(
        grpc_context, service,
        [](PlaceOrderRPC& rpc, PlaceOrderRPC::Request& request) -> asio::awaitable<void> {
            PlaceOrderRPC::Response response;
            response.set_order_id("o-" + request.sku());
            response.set_status("placed");
            co_await rpc.finish(response, grpc::Status::OK, asio::use_awaitable);
        },
        asio::detached);

    agrpc::register_awaitable_rpc_handler<GetOrderRPC>(grpc_context, service, &handle_get_order, asio::detached);
    agrpc::register_awaitable_rpc_handler<TrackOrderRPC>(grpc_context, service, &handle_track_order, asio::detached);
    agrpc::register_awaitable_rpc_handler<UploadItemsRPC>(grpc_context, service, handle_upload_items, asio::detached);
    agrpc::register_awaitable_rpc_handler<NegotiateRPC>(grpc_context, service, NegotiateHandler{}, asio::detached);
    register_cancel_order(grpc_context, service);

    grpc_context.run();
    return 0;
}
