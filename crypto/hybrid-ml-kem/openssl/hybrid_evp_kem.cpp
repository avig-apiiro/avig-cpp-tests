// OpenSSL 3.5+ EVP: the hybrid TLS KEMs are also exposed as EVP_PKEY key types and EVP_KEM algorithms of the default
// provider (providers/implementations/kem/mlx_kem.c), named "X25519MLKEM768", "X448MLKEM1024", "SecP256r1MLKEM768",
// "SecP384r1MLKEM1024" (case-insensitive name lookup). The name is only ever a string argument; there is no
// EVP_PKEY_* id, NID or getter for them. Encapsulate/decapsulate calls are generic and carry no algorithm by themselves.
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | keygen_by_name           | EVP_PKEY_CTX_new_from_name arg 2 "X25519MLKEM768"            | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   Hybrid-ML-KEM | quick_keygen             | EVP_PKEY_Q_keygen arg 3 "SecP256r1MLKEM768"                   | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   Hybrid-ML-KEM | keygen_and_encapsulate   | EVP_PKEY_CTX_new_from_name arg 2 "SecP384r1MLKEM1024"         | ParameterSet=ML-KEM-1024 CryptoFunction=keygen,encapsulate
//   Hybrid-ML-KEM | fetch_kem                | EVP_KEM_fetch arg 2 "X448MLKEM1024"                           | ParameterSet=ML-KEM-1024 CryptoFunction=encapsulate
//   Hybrid-ML-KEM | fetch_keymgmt            | EVP_KEYMGMT_fetch arg 2 "x25519mlkem768"                      | ParameterSet=ML-KEM-768 (lower case accepted)
//   Hybrid-ML-KEM | import_peer_key          | EVP_PKEY_CTX_new_from_name arg 2 kHybridKem (constexpr "X25519MLKEM768") | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   Hybrid-ML-KEM | unique_ptr_keygen        | EVP_PKEY_CTX_new_from_name arg 2 HYBRID_KEM_NAME (#define "SecP256r1MLKEM768") | ParameterSet=ML-KEM-768 CryptoFunction=keygen
// Expected NOT detected:
//   decapsulate_only: EVP_PKEY_decapsulate_init / EVP_PKEY_decapsulate on a pkey passed in | algorithm comes from the key, not from code
//   EVP_PKEY_CTX_new_from_pkey / EVP_PKEY_keygen_init / EVP_PKEY_generate                  | algorithm-agnostic

#include <openssl/evp.h>

#include <memory>
#include <vector>

#define HYBRID_KEM_NAME "SecP256r1MLKEM768"

namespace
{
constexpr const char* kHybridKem = "X25519MLKEM768";

using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
}

EVP_PKEY* keygen_by_name(OSSL_LIB_CTX* libctx)
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(libctx, "X25519MLKEM768", nullptr);
    if (ctx != nullptr && EVP_PKEY_keygen_init(ctx) > 0)
    {
        EVP_PKEY_generate(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY* quick_keygen()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "SecP256r1MLKEM768");
}

bool keygen_and_encapsulate(std::vector<unsigned char>& ciphertext, std::vector<unsigned char>& secret)
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* gen = EVP_PKEY_CTX_new_from_name(nullptr, "SecP384r1MLKEM1024", nullptr);
    EVP_PKEY_keygen_init(gen);
    EVP_PKEY_generate(gen, &pkey);
    EVP_PKEY_CTX_free(gen);

    EVP_PKEY_CTX* enc = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
    size_t ctLen = 0;
    size_t ssLen = 0;
    bool ok = EVP_PKEY_encapsulate_init(enc, nullptr) > 0
        && EVP_PKEY_encapsulate(enc, nullptr, &ctLen, nullptr, &ssLen) > 0;
    if (ok)
    {
        ciphertext.resize(ctLen);
        secret.resize(ssLen);
        ok = EVP_PKEY_encapsulate(enc, ciphertext.data(), &ctLen, secret.data(), &ssLen) > 0;
    }
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_free(pkey);
    return ok;
}

EVP_KEM* fetch_kem(OSSL_LIB_CTX* libctx)
{
    return EVP_KEM_fetch(libctx, "X448MLKEM1024", nullptr);
}

EVP_KEYMGMT* fetch_keymgmt(OSSL_LIB_CTX* libctx)
{
    return EVP_KEYMGMT_fetch(libctx, "x25519mlkem768", nullptr);
}

EVP_PKEY* import_peer_key(const unsigned char* encodedPublicKey, size_t length)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, kHybridKem, nullptr), &EVP_PKEY_CTX_free);
    EVP_PKEY* peer = nullptr;
    if (!ctx || EVP_PKEY_paramgen_init(ctx.get()) <= 0 || EVP_PKEY_paramgen(ctx.get(), &peer) <= 0)
    {
        return nullptr;
    }
    if (EVP_PKEY_set1_encoded_public_key(peer, encodedPublicKey, length) <= 0)
    {
        EVP_PKEY_free(peer);
        return nullptr;
    }
    PkeyCtxPtr encapsulator(EVP_PKEY_CTX_new_from_pkey(nullptr, peer, nullptr), &EVP_PKEY_CTX_free);
    EVP_PKEY_encapsulate_init(encapsulator.get(), nullptr);
    return peer;
}

EVP_PKEY* unique_ptr_keygen()
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, HYBRID_KEM_NAME, nullptr), &EVP_PKEY_CTX_free);
    EVP_PKEY* pkey = nullptr;
    if (ctx && EVP_PKEY_keygen_init(ctx.get()) > 0)
    {
        EVP_PKEY_keygen(ctx.get(), &pkey);
    }
    return pkey;
}

bool decapsulate_only(EVP_PKEY* privateKey, const unsigned char* ciphertext, size_t ciphertextLength,
                      std::vector<unsigned char>& secret)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, privateKey, nullptr), &EVP_PKEY_CTX_free);
    size_t ssLen = 0;
    if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) <= 0
        || EVP_PKEY_decapsulate(ctx.get(), nullptr, &ssLen, ciphertext, ciphertextLength) <= 0)
    {
        return false;
    }
    secret.resize(ssLen);
    return EVP_PKEY_decapsulate(ctx.get(), secret.data(), &ssLen, ciphertext, ciphertextLength) > 0;
}
