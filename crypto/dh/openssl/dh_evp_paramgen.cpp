// OpenSSL 3.x EVP: finite-field DH domain-parameter generation (p, g[, q]). In the EVP API DH is named either by a
// key-type constant (EVP_PKEY_DH, EVP_PKEY_DHX) passed to EVP_PKEY_CTX_new_id, by a key-type string passed to
// EVP_PKEY_CTX_new_from_name ("DH", "dhKeyAgreement", "DHX", "X9.42 DH", "dhpublicnumber", OIDs; case-insensitive),
// or by a DH-only setter in the symbol name (EVP_PKEY_CTX_set_dh_paramgen_*). The modulus size is a runtime argument.
// Expected EncryptionAlgorithm usages:
//   DH | paramgen_by_id           | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_DH                       | CryptoFunction=keygen
//   DH | paramgen_by_id           | EVP_PKEY_CTX_set_dh_paramgen_prime_len                      | KeyLength=2048 (arg 2)
//   DH | paramgen_by_id           | EVP_PKEY_CTX_set_dh_paramgen_generator                      | (generator 2, no property)
//   DH | paramgen_x942_by_id      | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_DHX                      | CryptoFunction=keygen (X9.42 DH)
//   DH | paramgen_x942_by_id      | EVP_PKEY_CTX_set_dh_paramgen_type                           | (DH_PARAMGEN_TYPE_FIPS_186_4)
//   DH | paramgen_x942_by_id      | EVP_PKEY_CTX_set_dh_paramgen_prime_len                      | KeyLength=3072
//   DH | paramgen_x942_by_id      | EVP_PKEY_CTX_set_dh_paramgen_subprime_len                   | (q bits 256, no property)
//   DH | paramgen_by_name         | EVP_PKEY_CTX_new_from_name arg 2 "DH"                       | CryptoFunction=keygen
//   DH | paramgen_by_name         | OSSL_PARAM_construct_size_t OSSL_PKEY_PARAM_FFC_PBITS       | KeyLength=kPrimeBits (constexpr 4096; "pbits" is shared with DSA, only DH because the ctx is "DH")
//   DH | paramgen_by_alias        | EVP_PKEY_CTX_new_from_name arg 2 "dhKeyAgreement"           | CryptoFunction=keygen (PKCS#3 alias of DH)
//   DH | paramgen_x942_by_name    | EVP_PKEY_CTX_new_from_name arg 2 "X9.42 DH"                 | CryptoFunction=keygen (alias of DHX)
//   DH | paramgen_ctrl_str        | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_DH                       | CryptoFunction=keygen
//   DH | paramgen_ctrl_str        | EVP_PKEY_CTX_ctrl_str arg 2 "dh_paramgen_prime_len"         | KeyLength=2048 (value is the string "2048", arg 3)
//   DH | paramgen_owned           | EVP_PKEY_CTX_new_from_name arg 2 kDhKeyType (constexpr "dh") | CryptoFunction=keygen (lowercase, unique_ptr wrapper)
//   DH | paramgen_owned           | EVP_PKEY_CTX_set_dh_paramgen_prime_len                      | KeyLength=APP_DH_BITS (#define 2048)
// Expected NOT detected:
//   EVP_PKEY_paramgen_init / EVP_PKEY_paramgen / EVP_PKEY_CTX_free | algorithm-agnostic; DH comes from the ctx above
//   OSSL_PARAM_construct_end                                       | generic

#include <openssl/core_names.h>
#include <openssl/dh.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <memory>

#define APP_DH_BITS 2048

namespace
{
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

constexpr size_t kPrimeBits = 4096;
constexpr const char* kDhKeyType = "dh";
}

EVP_PKEY* paramgen_by_id()
{
    EVP_PKEY* params = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_DH, nullptr);
    if (ctx == nullptr)
    {
        return nullptr;
    }
    if (EVP_PKEY_paramgen_init(ctx) > 0 && EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx, 2048) > 0 &&
        EVP_PKEY_CTX_set_dh_paramgen_generator(ctx, DH_GENERATOR_2) > 0)
    {
        EVP_PKEY_paramgen(ctx, &params);
    }
    EVP_PKEY_CTX_free(ctx);
    return params;
}

EVP_PKEY* paramgen_x942_by_id()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_DHX, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_paramgen_init(ctx.get()) <= 0)
    {
        return nullptr;
    }
    EVP_PKEY_CTX_set_dh_paramgen_type(ctx.get(), DH_PARAMGEN_TYPE_FIPS_186_4);
    EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx.get(), 3072);
    EVP_PKEY_CTX_set_dh_paramgen_subprime_len(ctx.get(), 256);
    EVP_PKEY_paramgen(ctx.get(), &params);
    return params;
}

EVP_PKEY* paramgen_by_name()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_paramgen_init(ctx.get()) <= 0)
    {
        return nullptr;
    }
    size_t bits = kPrimeBits;
    OSSL_PARAM settings[] = {
        OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_FFC_PBITS, &bits),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX_set_params(ctx.get(), settings);
    EVP_PKEY_paramgen(ctx.get(), &params);
    return params;
}

EVP_PKEY* paramgen_by_alias()
{
    EVP_PKEY* params = nullptr;
    auto ctx = PkeyCtxPtr(EVP_PKEY_CTX_new_from_name(nullptr, "dhKeyAgreement", nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_paramgen_init(ctx.get()) > 0)
    {
        EVP_PKEY_paramgen(ctx.get(), &params);
    }
    return params;
}

EVP_PKEY* paramgen_x942_by_name()
{
    EVP_PKEY* params = nullptr;
    auto ctx = PkeyCtxPtr(EVP_PKEY_CTX_new_from_name(nullptr, "X9.42 DH", nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_paramgen_init(ctx.get()) > 0)
    {
        EVP_PKEY_paramgen(ctx.get(), &params);
    }
    return params;
}

EVP_PKEY* paramgen_ctrl_str()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_DH, nullptr), &EVP_PKEY_CTX_free);
    if (ctx && EVP_PKEY_paramgen_init(ctx.get()) > 0 &&
        EVP_PKEY_CTX_ctrl_str(ctx.get(), "dh_paramgen_prime_len", "2048") > 0)
    {
        EVP_PKEY_paramgen(ctx.get(), &params);
    }
    return params;
}

EVP_PKEY* paramgen_owned()
{
    EVP_PKEY* params = nullptr;
    PkeyCtxPtr ctx{EVP_PKEY_CTX_new_from_name(nullptr, kDhKeyType, nullptr), &EVP_PKEY_CTX_free};
    if (ctx && EVP_PKEY_paramgen_init(ctx.get()) > 0)
    {
        EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx.get(), APP_DH_BITS);
        EVP_PKEY_paramgen(ctx.get(), &params);
    }
    return params;
}
