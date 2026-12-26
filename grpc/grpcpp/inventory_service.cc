// gRPC C++ (grpc/grpc v1.80, grpc++) - OUT-OF-LINE rpc definitions (Class::Rpc) for classes declared in inventory_service.h,
// with google.api.http transcoding annotations in protos/inventory.proto. The HTTP routes are served only behind a
// transcoding proxy (Envoy grpc_json_transcoder, grpc-gateway, ESPv2); the C++ server itself listens for gRPC.
//
// Expected endpoints (canonical gRPC route + each google.api.http binding, all on the same handler):
//   POST   /acme.inventory.v1.InventoryService/GetItem     -> acme::inventory::InventoryServiceImpl::GetItem
//   GET    /v1/items/{item_id}                            -> acme::inventory::InventoryServiceImpl::GetItem
//   GET    /v1/shelves/{shelf}/items/{item_id}            -> acme::inventory::InventoryServiceImpl::GetItem
//   POST   /acme.inventory.v1.InventoryService/ListItems   -> acme::inventory::InventoryServiceImpl::ListItems
//   GET    /v1/items                                      -> acme::inventory::InventoryServiceImpl::ListItems
//   POST   /acme.inventory.v1.InventoryService/CreateItem  -> acme::inventory::InventoryServiceImpl::CreateItem
//   POST   /v1/items                                      -> acme::inventory::InventoryServiceImpl::CreateItem
//   POST   /acme.inventory.v1.InventoryService/UpdateItem  -> acme::inventory::InventoryServiceImpl::UpdateItem
//   PATCH  /v1/items/{item.id}                            -> acme::inventory::InventoryServiceImpl::UpdateItem
//   PUT    /v1/items/{item.id}                            -> acme::inventory::InventoryServiceImpl::UpdateItem
//   POST   /acme.inventory.v1.InventoryService/DeleteItem  -> acme::inventory::InventoryServiceImpl::DeleteItem
//   DELETE /v1/items/{item_id}                            -> acme::inventory::InventoryServiceImpl::DeleteItem
//   POST   /acme.inventory.v1.InventoryService/WatchItems  -> acme::inventory::InventoryServiceImpl::WatchItems  [server streaming]
//   POST   /acme.inventory.v1.AdminService/Reindex         -> acme::inventory::AdminServiceImpl::Reindex         [callback]
//   POST   /v1/admin:reindex                              -> acme::inventory::AdminServiceImpl::Reindex
//   POST   /acme.inventory.v1.AdminService/Stats           -> acme::inventory::AdminServiceImpl::Stats           [callback]
//   GET    /v1/admin/stats                                -> acme::inventory::AdminServiceImpl::Stats
//
// Declared in the proto, never overridden (answers UNIMPLEMENTED, no handler to link):
//   POST   /acme.inventory.v1.InventoryService/ArchiveItem
//
// NOT endpoints: InventoryServiceImpl::Exists / ::Count (helpers, no matching rpc), LoadFile, main.

#include "inventory_service.h"

#include <fstream>
#include <memory>
#include <sstream>

namespace acme::inventory {

grpc::Status InventoryServiceImpl::GetItem(grpc::ServerContext* context, const v1::GetItemRequest* request,
                                           v1::Item* response) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = items_.find(request->item_id());
    if (it == items_.end()) {
        return grpc::Status(grpc::StatusCode::NOT_FOUND, "item not found");
    }
    *response = it->second;
    return grpc::Status::OK;
}

grpc::Status InventoryServiceImpl::ListItems(grpc::ServerContext* context, const v1::ListItemsRequest* request,
                                             v1::ListItemsResponse* response) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [id, item] : items_) {
        *response->add_items() = item;
    }
    return grpc::Status::OK;
}

grpc::Status InventoryServiceImpl::CreateItem(grpc::ServerContext* context, const v1::CreateItemRequest* request,
                                              v1::Item* response) {
    std::lock_guard<std::mutex> lock(mutex_);
    items_[request->item().id()] = request->item();
    *response = request->item();
    return grpc::Status::OK;
}

grpc::Status InventoryServiceImpl::UpdateItem(grpc::ServerContext* context, const v1::UpdateItemRequest* request,
                                              v1::Item* response) {
    if (!Exists(request->item().id())) {
        return grpc::Status(grpc::StatusCode::NOT_FOUND, "item not found");
    }
    std::lock_guard<std::mutex> lock(mutex_);
    items_[request->item().id()] = request->item();
    *response = request->item();
    return grpc::Status::OK;
}

grpc::Status InventoryServiceImpl::DeleteItem(grpc::ServerContext* context, const v1::DeleteItemRequest* request,
                                              v1::DeleteItemResponse* response) {
    std::lock_guard<std::mutex> lock(mutex_);
    items_.erase(request->item_id());
    return grpc::Status::OK;
}

grpc::Status InventoryServiceImpl::WatchItems(grpc::ServerContext* context, const v1::ListItemsRequest* request,
                                              grpc::ServerWriter<v1::Item>* writer) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [id, item] : items_) {
        writer->Write(item);
    }
    return grpc::Status::OK;
}

bool InventoryServiceImpl::Exists(const std::string& id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return items_.count(id) > 0;
}

int InventoryServiceImpl::Count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return static_cast<int>(items_.size());
}

grpc::ServerUnaryReactor* AdminServiceImpl::Reindex(grpc::CallbackServerContext* context,
                                                    const v1::ReindexRequest* request,
                                                    v1::ReindexResponse* response) {
    response->set_indexed(inventory_.Count());
    auto* reactor = context->DefaultReactor();
    reactor->Finish(grpc::Status::OK);
    return reactor;
}

grpc::ServerUnaryReactor* AdminServiceImpl::Stats(grpc::CallbackServerContext* context,
                                                  const v1::StatsRequest* request, v1::StatsResponse* response) {
    response->set_items(inventory_.Count());
    auto* reactor = context->DefaultReactor();
    reactor->Finish(grpc::Status::OK);
    return reactor;
}

}  // namespace acme::inventory

static std::string LoadFile(const std::string& path) {
    std::ifstream file(path);
    std::stringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
}

int main() {
    acme::inventory::InventoryServiceImpl inventory;
    acme::inventory::AdminServiceImpl admin(inventory);

    grpc::SslServerCredentialsOptions tls;
    tls.pem_key_cert_pairs.push_back({LoadFile("certs/server.key"), LoadFile("certs/server.crt")});

    grpc::ServerBuilder builder;
    builder.AddListeningPort("0.0.0.0:8443", grpc::SslServerCredentials(tls));
    builder.RegisterService(&inventory);
    builder.RegisterService(&admin);
    std::unique_ptr<grpc::Server> server = builder.BuildAndStart();
    server->Wait();
    return 0;
}
