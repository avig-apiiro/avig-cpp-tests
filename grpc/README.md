# C++ gRPC endpoint samples

A gRPC endpoint is declared in a `.proto` file (`service` + `rpc`) and implemented in C++. Its route is always
`POST /<package>.<Service>/<Rpc>` over HTTP/2 (`/<Service>/<Rpc>` when the proto has no `package`). An rpc with a
`google.api.http` option also gets each HTTP binding as a route, served through a transcoding proxy.

The C++ side has to be linked back to the proto rpc. How that works depends on the stack and on the API style.
Each source file starts with an `Expected endpoints` block in the format the HTTP samples in this repository use.

## Stacks and how a handler is bound to an rpc

| Directory    | Stack (version)          | Base type / binding                                                                  | Handler                                                                     |
|--------------|--------------------------|--------------------------------------------------------------------------------------|-----------------------------------------------------------------------------|
| `grpcpp/`    | grpc/grpc C++ (1.80; compile-checked with 1.62) | `<Svc>::Service` (sync)                                        | override `Status <Rpc>(ServerContext*, ...)`                                |
|              |                          | `<Svc>::CallbackService` (reactor)                                                   | override `Server*Reactor* <Rpc>(CallbackServerContext*, ...)`               |
|              |                          | `<Svc>::AsyncService` (completion queue), no override                                | the function calling `service->Request<Rpc>(ctx, req, responder, cq, cq, tag)` |
|              |                          | `<Svc>::StreamedUnaryService` / `WithStreamedUnaryMethod_<Rpc>`                      | override `Streamed<Rpc>` (method name is NOT the rpc name)                  |
|              |                          | `<Svc>::WithAsyncMethod_<Rpc><...>` / `WithCallbackMethod_` / `WithRawMethod_` ...   | mix per rpc; templates nest                                                 |
|              |                          | `grpc::CallbackGenericService` / `grpc::AsyncGenericService`                          | `CreateReactor` / `RequestCall`, dispatch on `context->method()` strings    |
| `asio-grpc/` | Tradias/asio-grpc 3.7.0  | template argument `agrpc::ServerRPC<&<Svc>::AsyncService::Request<Rpc>>`             | callable passed to `agrpc::register_{awaitable,callback,yield}_rpc_handler` |
|              | asio-grpc 2.x (legacy)   | first argument `&<Svc>::AsyncService::Request<Rpc>` of `agrpc::repeatedly_request`   | the lambda passed with it                                                   |
| `brpc/`      | Apache bRPC 1.18.0       | protoc `cc_generic_services` class `<Svc>`, `server.AddService(...)`                 | override `void <Rpc>(RpcController*, const Req*, Resp*, Closure*)`          |
| `trpc-cpp/`  | tRPC-Cpp 1.2.0           | trpc plugin class `<Svc>`, `RegisterService(name, impl)` + YAML `protocol: grpc`     | override `Status <Rpc>(ServerContextPtr, const Req*, Rep*)`                 |
| `userver/`   | userver 3.3 (ugrpc)      | codegen class `<Svc>Base` or `<Svc>Base::Component`                                  | override `<Rpc>Result <Rpc>(CallContext&, Req&&, ...)`                      |

## Notes for a matcher

- **Override-based forms** (sync, callback, bRPC, tRPC-Cpp, userver) work like the Python servicer matcher: find a class
  whose base type ends with the generated name (`<Svc>::Service`, `<Svc>::CallbackService`, `<Svc>`, `<Svc>Base`,
  `<Svc>Base::Component`) and link its methods by rpc name. The base can be fully qualified (`::helloworld::Greeter::Service`),
  reached through a `using` alias, nested in `WithXxxMethod_<Rpc><...>` templates, or a `struct`.
- **Out-of-line definitions** are the norm: the class is declared in a `.h`, and `Status Impl::Rpc(...)` is defined in a
  `.cc`. The base type is visible only in the header (`grpcpp/inventory_service.*`, `userver/src/weather_service.*`,
  `trpc-cpp/translator_service.*`).
- **Name exceptions:** `StreamedUnaryService` and `SplitStreamedService` handlers are named `Streamed<Rpc>`. Async handlers
  have no method named after the rpc; the binding is the `Request<Rpc>` call or the `ServerRPC<&...::Request<Rpc>>`
  template argument.
- **Same service, several protocols:** bRPC serves a service as gRPC and as HTTP+JSON (`/<pkg>.<Svc>/<Rpc>` or restful
  mappings) on one port. tRPC-Cpp takes the protocol from YAML, so the same class can be gRPC on one port and tRPC on
  another.
- **Implicit endpoints:** `grpc::EnableDefaultHealthCheckService(true)` adds `grpc.health.v1.Health/{Check,Watch}`,
  and `InitProtoReflectionServerBuilderPlugin()` adds the reflection service. bRPC adds HTTP builtin services
  (`/status`, `/vars`, ...).
- **Negatives:** client stubs (`Greeter::Stub`, `NewStub`, `stub->async()->Rpc`, `agrpc::ClientRPC`, bRPC `<Svc>_Stub`),
  mocks deriving from `<Svc>::StubInterface`, and classes with matching method names but no generated base
  (`grpcpp/client_not_endpoints.cc`). Generated code itself is not an endpoint either:
  `grpcpp/generated/ping.grpc.pb.cc` defines `Ping::Service::Ping` out of line as the default UNIMPLEMENTED body
  (protoc 25.3 / grpc_cpp_plugin 1.62.2 output, checked in on purpose).
- **Declared but not implemented:** rpcs with no override (or no `Request<Rpc>` / handler registration) answer
  UNIMPLEMENTED or hang. Each sample lists them separately.

## Building

`grpcpp/` and `asio-grpc/` need a googleapis checkout for `google/api/annotations.proto` (`-DGOOGLEAPIS_DIR=...`).
The grpc++ and asio-grpc v3 sources were compile-checked; `grpcpp/sync_server.cc` was also run and answered
`/helloworld.Greeter/SayHello` and `/grpc.health.v1.Health/Check`. The bRPC, tRPC-Cpp, userver and asio-grpc v2 sources
follow each project's published examples and were not compiled.
