// tRPC-Cpp v1.2.0 - service class declaration; rpc bodies are out of line in translator_service.cc.

#pragma once

#include "translator.trpc.pb.h"

namespace demo::translator {

class TranslatorServiceImpl : public ::trpc::demo::translator::Translator {
public:
    ::trpc::Status Translate(::trpc::ServerContextPtr context,
                             const ::trpc::demo::translator::TranslateRequest* request,
                             ::trpc::demo::translator::TranslateReply* reply) override;

    ::trpc::Status DetectLanguage(::trpc::ServerContextPtr context,
                                  const ::trpc::demo::translator::TranslateRequest* request,
                                  ::trpc::demo::translator::TranslateReply* reply) override;
};

}  // namespace demo::translator
