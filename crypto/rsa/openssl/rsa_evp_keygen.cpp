// OpenSSL 3.x EVP key generation for RSA. In the EVP API RSA is usually NOT in the function name: it is either a key-type
// constant (EVP_PKEY_RSA) or a key-type string ("RSA") passed to a generic EVP_PKEY_* function. Only a few helpers name
// RSA in the symbol (EVP_RSA_gen, EVP_PKEY_CTX_set_rsa_keygen_bits). Name strings are case-insensitive in OpenSSL 3.
// Expected EncryptionAlgorithm usages:
//   RSA | gen_one_liner            | EVP_RSA_gen (macro -> EVP_PKEY_Q_keygen(NULL, NULL, "RSA", bits))  | CryptoFunction=keygen KeyLength=3072
//   RSA | gen_quick                | EVP_PKEY_Q_keygen arg 3 "RSA"                                      | CryptoFunction=keygen KeyLength=4096 (variadic size_t arg 4)
//   RSA | gen_quick_pss            | EVP_PKEY_Q_keygen arg 3 "RSA-PSS"                                  | CryptoFunction=keygen KeyLength=2048 (PSS-restricted key)
//   RSA | gen_by_id                | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_RSA                             | CryptoFunction=keygen
//   RSA | gen_by_id                | EVP_PKEY_CTX_set_rsa_keygen_bits                                   | KeyLength=2048 (arg 2)
//   RSA | gen_by_id                | EVP_PKEY_CTX_set1_rsa_keygen_pubexp                                | (exponent only; RSA-only setter)
//   RSA | gen_by_name              | EVP_PKEY_CTX_new_from_name arg 2 "RSA"                             | CryptoFunction=keygen
//   RSA | gen_by_name              | OSSL_PARAM_construct_size_t OSSL_PKEY_PARAM_RSA_BITS               | KeyLength=3072 (param macro names RSA; its value is "bits")
//   RSA | gen_by_name_lowercase    | EVP_PKEY_CTX_new_from_name arg 2 "rsa"                             | CryptoFunction=keygen (case-insensitive)
//   RSA | gen_by_oid_alias         | EVP_PKEY_CTX_new_from_name arg 2 "rsaEncryption"                   | CryptoFunction=keygen (alias of RSA)
//   RSA | gen_pss_by_id            | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_RSA_PSS                         | CryptoFunction=keygen Padding=PSS
//   RSA | gen_pss_by_id            | EVP_PKEY_CTX_set_rsa_keygen_bits                                   | KeyLength=3072
//   RSA | gen_ctrl_str             | EVP_PKEY_CTX_new_id arg 1 EVP_PKEY_RSA                             | CryptoFunction=keygen
//   RSA | gen_ctrl_str             | EVP_PKEY_CTX_ctrl_str arg 2 "rsa_keygen_bits"                      | KeyLength=2048 (value is a string "2048", arg 3)
//   RSA | gen_owned                | EVP_PKEY_CTX_new_from_name arg 2 kRsaKeyType (constexpr "RSA")     | CryptoFunction=keygen (name via constant, unique_ptr wrapper)
//   RSA | gen_owned                | EVP_PKEY_CTX_set_rsa_keygen_bits                                   | KeyLength=kModulusBits (constexpr 2048; resolve if possible)
//   RSA | gen_macro                | EVP_PKEY_Q_keygen arg 3 APP_KEY_TYPE (#define "RSA")               | CryptoFunction=keygen KeyLength=APP_KEY_BITS (#define 2048)
// Expected NOT detected:
//   EVP_PKEY_keygen_init / EVP_PKEY_keygen / EVP_PKEY_generate | algorithm-agnostic; RSA comes from the ctx created above
//   BN_set_word(e, RSA_F4)                                     | RSA_F4 is just 65537; always next to an RSA keygen call anyway
//   gen_runtime_type: EVP_PKEY_Q_keygen with a runtime std::string | name not a literal

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include <memory>
#include <string>

#define APP_KEY_TYPE "RSA"
#define APP_KEY_BITS 2048

EVP_PKEY* gen_one_liner()
{
    return EVP_RSA_gen(3072);
}

EVP_PKEY* gen_quick()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(4096));
}

EVP_PKEY* gen_quick_pss()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA-PSS", static_cast<size_t>(2048));
}

EVP_PKEY* gen_by_id()
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    BIGNUM* e = BN_new();
    BN_set_word(e, RSA_F4);
    if (EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) > 0 &&
        EVP_PKEY_CTX_set1_rsa_keygen_pubexp(ctx, e) > 0)
    {
        EVP_PKEY_keygen(ctx, &pkey);
    }
    BN_free(e);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* gen_by_name()
{
    EVP_PKEY* pkey = nullptr;
    size_t bits = 3072;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_set_params(ctx, params) > 0)
    {
        EVP_PKEY_generate(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* gen_by_name_lowercase()
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "rsa", nullptr);
    if (EVP_PKEY_keygen_init(ctx) > 0)
    {
        EVP_PKEY_generate(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* gen_by_oid_alias()
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "rsaEncryption", nullptr);
    if (EVP_PKEY_keygen_init(ctx) > 0)
    {
        EVP_PKEY_generate(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* gen_pss_by_id()
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS, nullptr);
    if (EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072) > 0)
    {
        EVP_PKEY_keygen(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* gen_ctrl_str()
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_ctrl_str(ctx, "rsa_keygen_bits", "2048") > 0)
    {
        EVP_PKEY_keygen(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

namespace keys
{
constexpr const char* kRsaKeyType = "RSA";
constexpr int kModulusBits = 2048;

struct PkeyCtxDeleter
{
    void operator()(EVP_PKEY_CTX* ctx) const { EVP_PKEY_CTX_free(ctx); }
};
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

PkeyPtr gen_owned()
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, kRsaKeyType, nullptr));
    EVP_PKEY* raw = nullptr;
    if (ctx && EVP_PKEY_keygen_init(ctx.get()) > 0 && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), kModulusBits) > 0)
    {
        EVP_PKEY_generate(ctx.get(), &raw);
    }
    return PkeyPtr(raw, &EVP_PKEY_free);
}
} // namespace keys

EVP_PKEY* gen_macro()
{
    auto* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, APP_KEY_TYPE, static_cast<size_t>(APP_KEY_BITS));
    return pkey;
}

EVP_PKEY* gen_runtime_type(const std::string& type)
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, type.c_str(), static_cast<size_t>(2048));
}
