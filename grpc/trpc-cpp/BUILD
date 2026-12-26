load("@trpc_cpp//trpc:trpc.bzl", "trpc_proto_library")

trpc_proto_library(
    name = "translator_proto",
    srcs = ["translator.proto"],
    use_trpc_plugin = True,
)

cc_binary(
    name = "translator_server",
    srcs = [
        "server.cc",
        "translator_service.cc",
        "translator_service.h",
    ],
    deps = [
        ":translator_proto",
        "@trpc_cpp//trpc/common:trpc_app",
    ],
)
