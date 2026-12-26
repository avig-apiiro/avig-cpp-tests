// gRPC C++ (grpc/grpc v1.80, grpc++) - service classes DECLARED in a header; the rpc methods are DEFINED out of line in
// inventory_service.cc. Endpoints are listed in inventory_service.cc, where the handler bodies live.

#pragma once

#include "inventory.grpc.pb.h"

#include <grpcpp/grpcpp.h>

#include <map>
#include <mutex>
#include <string>

namespace acme::inventory {

// v1 resolves to the proto namespace acme::inventory::v1 from inside acme::inventory.
class InventoryServiceImpl final : public v1::InventoryService::Service {
public:
    grpc::Status GetItem(grpc::ServerContext* context, const v1::GetItemRequest* request, v1::Item* response) override;
    grpc::Status ListItems(grpc::ServerContext* context, const v1::ListItemsRequest* request,
                           v1::ListItemsResponse* response) override;
    grpc::Status CreateItem(grpc::ServerContext* context, const v1::CreateItemRequest* request,
                            v1::Item* response) override;
    grpc::Status UpdateItem(grpc::ServerContext* context, const v1::UpdateItemRequest* request,
                            v1::Item* response) override;
    grpc::Status DeleteItem(grpc::ServerContext* context, const v1::DeleteItemRequest* request,
                            v1::DeleteItemResponse* response) override;
    grpc::Status WatchItems(grpc::ServerContext* context, const v1::ListItemsRequest* request,
                            grpc::ServerWriter<v1::Item>* writer) override;

    int Count() const;

private:
    bool Exists(const std::string& id) const;

    mutable std::mutex mutex_;
    std::map<std::string, v1::Item> items_;
};

class AdminServiceImpl final : public v1::AdminService::CallbackService {
public:
    explicit AdminServiceImpl(const InventoryServiceImpl& inventory) : inventory_(inventory) {}

    grpc::ServerUnaryReactor* Reindex(grpc::CallbackServerContext* context, const v1::ReindexRequest* request,
                                      v1::ReindexResponse* response) override;
    grpc::ServerUnaryReactor* Stats(grpc::CallbackServerContext* context, const v1::StatsRequest* request,
                                    v1::StatsResponse* response) override;

private:
    const InventoryServiceImpl& inventory_;
};

}  // namespace acme::inventory
