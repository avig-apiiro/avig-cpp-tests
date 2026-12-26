// tRPC-Cpp v1.2.0 - rpc handlers, Status Rpc(ServerContextPtr, const Req*, Rep*), defined out of line.
// Whether these answer gRPC is decided by trpc_cpp_fiber.yaml, not by the code: the service name passed to
// RegisterService (server.cc) selects a /server/service entry, and that entry's `protocol:` picks the wire protocol.
//
// Expected endpoints (see translator.proto, server.cc, trpc_cpp_fiber.yaml):
//   POST /trpc.demo.translator.Translator/Translate       -> demo::translator::TranslatorServiceImpl::Translate       [protocol: grpc, port 24656]
//   POST /trpc.demo.translator.Translator/DetectLanguage  -> demo::translator::TranslatorServiceImpl::DetectLanguage  [protocol: grpc, port 24656]
//
// The same implementation is also registered as trpc.demo.translator.TranslatorTrpc (protocol: trpc, port 24657):
// tRPC binary protocol, not gRPC and not HTTP.

#include "translator_service.h"

#include <string>

#include "trpc/common/status.h"

namespace demo::translator {

::trpc::Status TranslatorServiceImpl::Translate(::trpc::ServerContextPtr context,
                                                const ::trpc::demo::translator::TranslateRequest* request,
                                                ::trpc::demo::translator::TranslateReply* reply) {
    reply->set_text("[" + request->target_language() + "] " + request->text());
    reply->set_language(request->target_language());
    return ::trpc::kSuccStatus;
}

::trpc::Status TranslatorServiceImpl::DetectLanguage(::trpc::ServerContextPtr context,
                                                     const ::trpc::demo::translator::TranslateRequest* request,
                                                     ::trpc::demo::translator::TranslateReply* reply) {
    reply->set_language(request->text().empty() ? "und" : "en");
    return ::trpc::kSuccStatus;
}

}  // namespace demo::translator
