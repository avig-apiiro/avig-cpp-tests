// OpenSSL 3.5+ EVP: ML-KEM key generation. OpenSSL has no ML-KEM-specific function or EVP_* getter: the algorithm is
// named ONLY by a string argument (key type name) or by NID_ML_KEM_* / LN_/SN_ macros from <openssl/obj_mac.h>.
// Accepted names (case-insensitive, verified with `openssl list -kem-algorithms` and EVP_PKEY_Q_keygen on 3.5.2):
//   "ML-KEM-512" "ML-KEM-768" "ML-KEM-1024", "MLKEM512" "MLKEM768" "MLKEM1024",
//   "id-alg-ml-kem-512|768|1024", OIDs "2.16.840.1.101.3.4.4.1|2|3". Bare "ML-KEM" and "Kyber768" are NOT accepted.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | quick_keygen_768        | EVP_PKEY_Q_keygen arg 3 "ML-KEM-768"              | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | quick_keygen_alias      | EVP_PKEY_Q_keygen arg 3 "MLKEM512"                | ParameterSet=ML-KEM-512 CryptoFunction=keygen
//   ML-KEM | quick_keygen_lowercase  | EVP_PKEY_Q_keygen arg 3 "ml-kem-1024"             | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | ctx_keygen_1024         | EVP_PKEY_CTX_new_from_name arg 2 "ML-KEM-1024"    | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | ctx_keygen_ln_macro     | EVP_PKEY_CTX_new_from_name arg 2 LN_ML_KEM_768    | ParameterSet=ML-KEM-768 CryptoFunction=keygen (macro = "ML-KEM-768")
//   ML-KEM | ctx_keygen_sn_macro     | EVP_PKEY_CTX_new_from_name arg 2 SN_ML_KEM_512    | ParameterSet=ML-KEM-512 CryptoFunction=keygen (macro = "id-alg-ml-kem-512")
//   ML-KEM | ctx_keygen_oid          | EVP_PKEY_CTX_new_from_name arg 2 "2.16.840.1.101.3.4.4.2" | ParameterSet=ML-KEM-768 CryptoFunction=keygen (optional, rare)
//   ML-KEM | ctx_keygen_nid          | EVP_PKEY_CTX_new_id arg 1 NID_ML_KEM_768          | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | seeded_keygen           | EVP_PKEY_CTX_new_from_name arg 2 "ML-KEM-768"     | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | seeded_keygen           | OSSL_PKEY_PARAM_ML_KEM_SEED                       | (ML-KEM-only param name "seed"; optional signal)
//   ML-KEM | kConstAlg keygen        | EVP_PKEY_Q_keygen arg 3 kKemName (constexpr "ML-KEM-768") | ParameterSet=ML-KEM-768 (needs constant resolution)
//   ML-KEM | unique_ptr_keygen       | EVP_PKEY_CTX_new_from_name arg 2 "MLKEM768" inside std::unique_ptr | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | kPreferredKem           | "MLKEM768" constant, not an argument of a TLS group setter | ParameterSet=ML-KEM-768 (no proof of TLS -> ML-KEM)
// Expected NOT detected:
//   EVP_PKEY_keygen_init / EVP_PKEY_generate / EVP_PKEY_keygen | generic, also RSA/EC/X25519/hybrid keygen
//   dynamic_name: "ML-KEM-" + std::to_string(level) | runtime-built name, not statically resolvable

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>

#include <memory>
#include <string>

namespace
{
constexpr const char* kKemName = "ML-KEM-768";

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

EVP_PKEY* generate_with(EVP_PKEY_CTX* ctx)
{
    EVP_PKEY* key = nullptr;
    if (ctx == nullptr || EVP_PKEY_keygen_init(ctx) <= 0)
    {
        return nullptr;
    }
    if (EVP_PKEY_generate(ctx, &key) <= 0)
    {
        return nullptr;
    }
    return key;
}
}

EVP_PKEY* quick_keygen_768()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768");
}

EVP_PKEY* quick_keygen_alias()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "MLKEM512");
}

EVP_PKEY* quick_keygen_lowercase()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "ml-kem-1024");
}

EVP_PKEY* quick_keygen_constant()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, kKemName);
}

EVP_PKEY* ctx_keygen_1024(OSSL_LIB_CTX* libctx)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(libctx, "ML-KEM-1024", nullptr);
    EVP_PKEY* key = generate_with(ctx);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* ctx_keygen_ln_macro()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, LN_ML_KEM_768, nullptr);
    EVP_PKEY* key = generate_with(ctx);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* ctx_keygen_sn_macro()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, SN_ML_KEM_512, "provider=default");
    EVP_PKEY* key = generate_with(ctx);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* ctx_keygen_oid()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "2.16.840.1.101.3.4.4.2", nullptr);
    EVP_PKEY* key = generate_with(ctx);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* ctx_keygen_nid()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(NID_ML_KEM_768, nullptr);
    EVP_PKEY* key = generate_with(ctx);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* seeded_keygen(unsigned char (&seed)[64])
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
    EVP_PKEY* key = nullptr;
    if (ctx != nullptr && EVP_PKEY_keygen_init(ctx) > 0)
    {
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof(seed)),
            OSSL_PARAM_construct_end(),
        };
        if (EVP_PKEY_CTX_set_params(ctx, params) > 0)
        {
            EVP_PKEY_generate(ctx, &key);
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

PkeyPtr unique_ptr_keygen()
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "MLKEM768", nullptr), &EVP_PKEY_CTX_free);
    auto key = PkeyPtr(generate_with(ctx.get()), &EVP_PKEY_free);
    return key;
}

EVP_PKEY* dynamic_name(int level)
{
    const std::string name = "ML-KEM-" + std::to_string(level);
    return EVP_PKEY_Q_keygen(nullptr, nullptr, name.c_str());
}

const char* const kPreferredKem = "MLKEM768";

const char* preferred_kem_name()
{
    return kPreferredKem;
}
