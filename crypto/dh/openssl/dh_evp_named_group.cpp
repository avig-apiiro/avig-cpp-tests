// OpenSSL 3.x EVP: DH with a named group (RFC 7919 ffdhe*, RFC 3526 MODP, RFC 5114) and DH keys built or loaded from
// p/g. The group is a string ("ffdhe2048", "modp_2048", "dh_2048_256"; case-insensitive, matched with
// OPENSSL_strcasecmp) or a NID (NID_ffdhe2048, NID_modp_2048). The group name carries the modulus size: ffdheN and
// modp_N -> KeyLength=N, dh_1024_160 -> 1024, dh_2048_224 / dh_2048_256 -> 2048.
// "group" (OSSL_PKEY_PARAM_GROUP_NAME) and EVP_PKEY_CTX_set_group_name are SHARED with EC: the value decides DH vs EC.
// Expected EncryptionAlgorithm usages:
//   DH | keygen_ffdhe_params        | EVP_PKEY_CTX_new_from_name arg 2 "DH"                                  | CryptoFunction=keygen
//   DH | keygen_ffdhe_params        | OSSL_PARAM_construct_utf8_string OSSL_PKEY_PARAM_GROUP_NAME "ffdhe2048" | KeyLength=2048
//   DH | keygen_set_group_name      | EVP_PKEY_CTX_new_from_name arg 2 "DH"                                  | CryptoFunction=keygen
//   DH | keygen_set_group_name      | EVP_PKEY_CTX_set_group_name arg 2 "modp_3072"                          | KeyLength=3072 (RFC 3526 MODP)
//   DH | paramgen_by_nid            | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_DH                                  | CryptoFunction=keygen
//   DH | paramgen_by_nid            | EVP_PKEY_CTX_set_dh_nid arg 2 NID_ffdhe4096                            | KeyLength=4096
//   DH | paramgen_rfc5114           | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_DHX                                 | CryptoFunction=keygen
//   DH | paramgen_rfc5114           | EVP_PKEY_CTX_set_dhx_rfc5114 arg 2 2                                   | KeyLength=2048 (1->1024_160, 2->2048_224, 3->2048_256)
//   DH | paramgen_rfc5114_dh        | EVP_PKEY_CTX_set_dh_rfc5114 arg 2 3                                    | KeyLength=2048
//   DH | paramgen_ctrl_str_group    | EVP_PKEY_CTX_ctrl_str arg 2 "dh_param" arg 3 "ffdhe3072"                | KeyLength=3072
//   DH | keygen_group_macro         | EVP_PKEY_CTX_new_from_name arg 2 APP_KEX_ALG (#define "DH")            | CryptoFunction=keygen
//   DH | keygen_group_macro         | EVP_PKEY_CTX_set_group_name arg 2 APP_DH_GROUP (#define "FFDHE8192")   | KeyLength=8192 (upper case accepted)
//   DH | from_pg                    | EVP_PKEY_CTX_new_from_name arg 2 "DH"                                  | (import of p/g; KeyLength not static)
//   DH | load_params_pem            | OSSL_DECODER_CTX_new_for_pkey arg 4 "DH"                               | (decoding DH params)
//   DH | keyexch_fetch              | EVP_KEYEXCH_fetch arg 2 "DH"                                           | CryptoFunction=keyagree
// Expected NOT detected:
//   EVP_PKEY_keygen_init / EVP_PKEY_generate / EVP_PKEY_CTX_set_params / EVP_PKEY_fromdata | algorithm-agnostic
//   OSSL_PARAM_BLD_push_BN(OSSL_PKEY_PARAM_FFC_P / _G)                                       | FFC params shared with DSA
//   EVP_PKEY_CTX_new_from_pkey(params) + EVP_PKEY_keygen                                      | type comes from params

#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/dh.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

#include <memory>

#define APP_KEX_ALG "DH"
#define APP_DH_GROUP "FFDHE8192"

namespace
{
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
}

EVP_PKEY* keygen_ffdhe_params()
{
    EVP_PKEY* key = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0)
    {
        return nullptr;
    }
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>("ffdhe2048"), 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX_set_params(ctx.get(), params);
    EVP_PKEY_generate(ctx.get(), &key);
    return key;
}

EVP_PKEY* keygen_set_group_name()
{
    EVP_PKEY* key = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_keygen_init(ctx.get()) > 0 && EVP_PKEY_CTX_set_group_name(ctx.get(), "modp_3072") > 0)
    {
        EVP_PKEY_generate(ctx.get(), &key);
    }
    return key;
}

EVP_PKEY* paramgen_by_nid()
{
    EVP_PKEY* params = nullptr;
    EVP_PKEY* key = nullptr;
    PkeyCtxPtr paramCtx(EVP_PKEY_CTX_new_id(EVP_PKEY_DH, nullptr), &EVP_PKEY_CTX_free);
    if (!paramCtx || EVP_PKEY_paramgen_init(paramCtx.get()) <= 0 ||
        EVP_PKEY_CTX_set_dh_nid(paramCtx.get(), NID_ffdhe4096) <= 0 || EVP_PKEY_paramgen(paramCtx.get(), &params) <= 0)
    {
        return nullptr;
    }
    PkeyCtxPtr keyCtx(EVP_PKEY_CTX_new_from_pkey(nullptr, params, nullptr), &EVP_PKEY_CTX_free);
    if (keyCtx && EVP_PKEY_keygen_init(keyCtx.get()) > 0)
    {
        EVP_PKEY_keygen(keyCtx.get(), &key);
    }
    EVP_PKEY_free(params);
    return key;
}

EVP_PKEY* paramgen_rfc5114()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_DHX, nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_paramgen_init(ctx.get()) > 0 && EVP_PKEY_CTX_set_dhx_rfc5114(ctx.get(), 2) > 0)
    {
        EVP_PKEY_paramgen(ctx.get(), &params);
    }
    return params;
}

EVP_PKEY* paramgen_rfc5114_dh()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_DHX, nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_paramgen_init(ctx.get()) > 0 && EVP_PKEY_CTX_set_dh_rfc5114(ctx.get(), 3) > 0)
    {
        EVP_PKEY_paramgen(ctx.get(), &params);
    }
    return params;
}

EVP_PKEY* paramgen_ctrl_str_group()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_DH, nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_paramgen_init(ctx.get()) > 0 && EVP_PKEY_CTX_ctrl_str(ctx.get(), "dh_param", "ffdhe3072") > 0)
    {
        EVP_PKEY_paramgen(ctx.get(), &params);
    }
    return params;
}

EVP_PKEY* keygen_group_macro()
{
    EVP_PKEY* key = nullptr;
    auto ctx = PkeyCtxPtr(EVP_PKEY_CTX_new_from_name(nullptr, APP_KEX_ALG, nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_keygen_init(ctx.get()) > 0 && EVP_PKEY_CTX_set_group_name(ctx.get(), APP_DH_GROUP) > 0)
    {
        EVP_PKEY_generate(ctx.get(), &key);
    }
    return key;
}

EVP_PKEY* from_pg(const BIGNUM* p, const BIGNUM* g)
{
    EVP_PKEY* params = nullptr;
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p);
    OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g);
    OSSL_PARAM* built = OSSL_PARAM_BLD_to_param(bld);
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_fromdata_init(ctx.get()) > 0)
    {
        EVP_PKEY_fromdata(ctx.get(), &params, EVP_PKEY_KEY_PARAMETERS, built);
    }
    OSSL_PARAM_free(built);
    OSSL_PARAM_BLD_free(bld);
    return params;
}

EVP_PKEY* load_params_pem(const unsigned char* pem, size_t pemLen)
{
    EVP_PKEY* params = nullptr;
    OSSL_DECODER_CTX* dctx =
        OSSL_DECODER_CTX_new_for_pkey(&params, "PEM", nullptr, "DH", EVP_PKEY_KEY_PARAMETERS, nullptr, nullptr);
    if (dctx != nullptr)
    {
        OSSL_DECODER_from_data(dctx, &pem, &pemLen);
        OSSL_DECODER_CTX_free(dctx);
    }
    return params;
}

bool keyexch_fetch()
{
    EVP_KEYEXCH* exchange = EVP_KEYEXCH_fetch(nullptr, "DH", nullptr);
    bool available = exchange != nullptr;
    EVP_KEYEXCH_free(exchange);
    return available;
}
