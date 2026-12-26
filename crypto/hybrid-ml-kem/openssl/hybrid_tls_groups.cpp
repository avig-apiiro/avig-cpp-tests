// OpenSSL 3.5+ TLS: hybrid ML-KEM groups configured by name in a group-list string. OpenSSL has no NID or
// SSL_GROUP_* constant for a hybrid group, so the name string is the only signal. Group names are matched
// case-insensitively (OPENSSL_strcasecmp in ssl/t1_lib.c). List syntax: ':' separates groups, '/' separates tuples,
// a '?' prefix ignores an unknown group, a '*' prefix requests a key share, a '-' prefix REMOVES the group.
// SSL_CTX_set1_groups_list / SSL_set1_groups_list / SSL_CTX_set1_curves_list are macros over SSL_CTX_ctrl / SSL_ctrl.
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | ctx_groups_list          | SSL_CTX_set1_groups_list arg 2 "X25519MLKEM768:X25519"             | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ssl_groups_list_prefixes | SSL_set1_groups_list arg 2 "?*SecP256r1MLKEM768 / secp256r1"      | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | curves_alias             | SSL_CTX_set1_curves_list arg 2 "SecP384r1MLKEM1024:secp384r1"     | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | x448_hybrid              | SSL_CTX_set1_groups_list arg 2 "X448MLKEM1024:x448"               | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | ssl_conf_groups          | SSL_CONF_cmd arg 2 "Groups" arg 3 "x25519mlkem768:x25519"         | ParameterSet=ML-KEM-768 (lower case accepted)
//   Hybrid-ML-KEM | ssl_conf_cmdline         | SSL_CONF_cmd arg 2 "-groups" arg 3 "SecP256r1MLKEM768"            | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | constant_list            | SSL_CTX_set1_groups_list arg 2 kPqGroups (constexpr "X25519MLKEM768:...") | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | macro_list               | SSL_CTX_set1_groups_list arg 2 APP_TLS_GROUPS (#define "...SecP384r1MLKEM1024...") | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | unique_ptr_ctx           | SSL_CTX_set1_groups_list arg 2 "X25519MLKEM768" on ctx.get()       | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | std_string_list         | SSL_CTX_set1_groups_list arg 2 groups.c_str() (std::string from "X25519MLKEM768") | ParameterSet=ML-KEM-768 (needs local string tracking)
//   Hybrid-ML-KEM | newer_openssl_names      | SSL_CTX_set1_groups_list arg 2 "MLKEM1024X448:MLKEM512X25519:SecP256r1MLKEM512:curveSM2MLKEM768" | ParameterSet=ML-KEM-1024 (first match; list also has 512 and 768)
// Expected NOT detected:
//   SSL_CTX_new / TLS_method / SSL_new                                  | algorithm-agnostic
//   SSL_CONF_cmd(cctx, "CipherString", ...)                              | not a group command

#include <openssl/ssl.h>

#include <memory>
#include <string>

#define APP_TLS_GROUPS "SecP384r1MLKEM1024:X25519MLKEM768:secp384r1"

namespace
{
constexpr const char* kPqGroups = "X25519MLKEM768:SecP256r1MLKEM768:X25519";
}

int ctx_groups_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
}

int ssl_groups_list_prefixes(SSL* ssl)
{
    return SSL_set1_groups_list(ssl, "?*SecP256r1MLKEM768 / secp256r1");
}

int curves_alias(SSL_CTX* ctx)
{
    return SSL_CTX_set1_curves_list(ctx, "SecP384r1MLKEM1024:secp384r1");
}

int x448_hybrid(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "X448MLKEM1024:x448");
}

int ssl_conf_groups(SSL_CTX* ctx)
{
    SSL_CONF_CTX* cctx = SSL_CONF_CTX_new();
    SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_CLIENT);
    SSL_CONF_CTX_set_ssl_ctx(cctx, ctx);
    int rc = SSL_CONF_cmd(cctx, "Groups", "x25519mlkem768:x25519");
    SSL_CONF_CTX_finish(cctx);
    SSL_CONF_CTX_free(cctx);
    return rc;
}

int ssl_conf_cmdline(SSL_CTX* ctx)
{
    SSL_CONF_CTX* cctx = SSL_CONF_CTX_new();
    SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_CMDLINE | SSL_CONF_FLAG_SERVER);
    SSL_CONF_CTX_set_ssl_ctx(cctx, ctx);
    int rc = SSL_CONF_cmd(cctx, "-groups", "SecP256r1MLKEM768");
    SSL_CONF_CTX_free(cctx);
    return rc;
}

int constant_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, kPqGroups);
}

int macro_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, APP_TLS_GROUPS);
}

std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> unique_ptr_ctx()
{
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()), &SSL_CTX_free);
    if (!ctx)
    {
        return ctx;
    }
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION);
    SSL_CTX_set1_groups_list(ctx.get(), "X25519MLKEM768");
    return ctx;
}

int std_string_list(SSL_CTX* ctx, bool allowClassicalFallback)
{
    std::string groups = "X25519MLKEM768";
    if (allowClassicalFallback)
    {
        groups += ":X25519";
    }
    return SSL_CTX_set1_groups_list(ctx, groups.c_str());
}

// OpenSSL master (after 4.0) adds MLKEM1024X448 (TLS name; X448MLKEM1024 stays a KEM alias), MLKEM512X25519 and
// SecP256r1MLKEM512; OpenSSL 4.0 adds curveSM2MLKEM768. All are ML-KEM hybrids.
int newer_openssl_names(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "?MLKEM1024X448:?MLKEM512X25519:?SecP256r1MLKEM512:?curveSM2MLKEM768");
}
