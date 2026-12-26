// OpenSSL 3.5+ EVP: ML-KEM encapsulation / decapsulation and raw key import. EVP_PKEY_encapsulate[_init] and
// EVP_PKEY_decapsulate[_init] are GENERIC: the same calls run RSA-KEM (RSASVE), EC/X25519/X448 DHKEM and the hybrid
// TLS KEMs (X25519MLKEM768 ...). The ML-KEM key type is only visible where the key was generated or imported, or in
// an explicit name: EVP_KEM_fetch(.., "ML-KEM-768", ..), EVP_PKEY_is_a(pkey, "ML-KEM-768"),
// EVP_PKEY_new_raw_public_key_ex(.., "ML-KEM-768", ..), EVP_PKEY_CTX_new_from_name(.., "ML-KEM-768", ..) + fromdata,
// OSSL_DECODER_CTX_new_for_pkey(.., "ML-KEM-768", ..).
// Expected EncryptionAlgorithm usages:
//   ML-KEM | import_peer_public    | EVP_PKEY_new_raw_public_key_ex arg 2 "ML-KEM-768"   | ParameterSet=ML-KEM-768
//   ML-KEM | import_own_private    | EVP_PKEY_new_raw_private_key_ex arg 2 "ML-KEM-1024" | ParameterSet=ML-KEM-1024
//   ML-KEM | import_fromdata       | EVP_PKEY_CTX_new_from_name arg 2 "ML-KEM-512"       | ParameterSet=ML-KEM-512
//   ML-KEM | decode_der_public     | OSSL_DECODER_CTX_new_for_pkey arg 5 "ML-KEM-768"    | ParameterSet=ML-KEM-768 (keytype arg)
//   ML-KEM | fetch_kem             | EVP_KEM_fetch arg 2 "ML-KEM-768"                    | ParameterSet=ML-KEM-768
//   ML-KEM | encapsulate_checked   | EVP_PKEY_is_a arg 2 "ML-KEM-768"                    | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate (type guard)
//   ML-KEM | decapsulate_checked   | EVP_PKEY_is_a arg 2 "MLKEM1024"                     | ParameterSet=ML-KEM-1024 CryptoFunction=decapsulate (type guard)
// Expected NOT detected:
//   EVP_PKEY_CTX_new_from_pkey / EVP_PKEY_encapsulate_init / EVP_PKEY_encapsulate | generic KEM API (RSA, DHKEM, hybrid)
//   EVP_PKEY_decapsulate_init / EVP_PKEY_decapsulate                               | generic KEM API
//   OSSL_KEM_PARAM_IKME ("ikme")                                                     | shared by ML-KEM and DHKEM
//   OSSL_ML_KEM_768_CIPHERTEXT_BYTES / OSSL_ML_KEM_SHARED_SECRET_BYTES (openssl/ml_kem) | size constants only, no operation

#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/evp.h>
#include <openssl/ml_kem.h>
#include <openssl/params.h>

#include <array>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace
{
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
}

EVP_PKEY* import_peer_public(const std::vector<unsigned char>& encapsulationKey)
{
    return EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-768", nullptr, encapsulationKey.data(),
                                          encapsulationKey.size());
}

EVP_PKEY* import_own_private(const std::vector<unsigned char>& decapsulationKey)
{
    return EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-KEM-1024", nullptr, decapsulationKey.data(),
                                           decapsulationKey.size());
}

EVP_PKEY* import_fromdata(std::vector<unsigned char>& publicKey)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-512", nullptr), &EVP_PKEY_CTX_free);
    EVP_PKEY* key = nullptr;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, publicKey.data(), publicKey.size()),
        OSSL_PARAM_construct_end(),
    };
    if (ctx && EVP_PKEY_fromdata_init(ctx.get()) > 0)
    {
        EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_PUBLIC_KEY, params);
    }
    return key;
}

EVP_PKEY* decode_der_public(const unsigned char* der, size_t derLen)
{
    EVP_PKEY* key = nullptr;
    OSSL_DECODER_CTX* dctx = OSSL_DECODER_CTX_new_for_pkey(&key, "DER", "SubjectPublicKeyInfo", "ML-KEM-768",
                                                           EVP_PKEY_PUBLIC_KEY, nullptr, nullptr);
    if (dctx != nullptr)
    {
        OSSL_DECODER_from_data(dctx, &der, &derLen);
    }
    OSSL_DECODER_CTX_free(dctx);
    return key;
}

bool fetch_kem()
{
    EVP_KEM* kem = EVP_KEM_fetch(nullptr, "ML-KEM-768", nullptr);
    const bool available = kem != nullptr;
    EVP_KEM_free(kem);
    return available;
}

std::optional<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> encapsulate_checked(EVP_PKEY* peer)
{
    if (!EVP_PKEY_is_a(peer, "ML-KEM-768"))
    {
        return std::nullopt;
    }
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, peer, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) <= 0)
    {
        return std::nullopt;
    }
    std::vector<unsigned char> ciphertext(OSSL_ML_KEM_768_CIPHERTEXT_BYTES);
    std::vector<unsigned char> secret(OSSL_ML_KEM_SHARED_SECRET_BYTES);
    size_t ciphertextLen = ciphertext.size();
    size_t secretLen = secret.size();
    if (EVP_PKEY_encapsulate(ctx.get(), ciphertext.data(), &ciphertextLen, secret.data(), &secretLen) <= 0)
    {
        return std::nullopt;
    }
    return std::make_pair(ciphertext, secret);
}

std::optional<std::array<unsigned char, 32>> decapsulate_checked(EVP_PKEY* own, const std::vector<unsigned char>& ct)
{
    if (!EVP_PKEY_is_a(own, "MLKEM1024"))
    {
        return std::nullopt;
    }
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr), &EVP_PKEY_CTX_free);
    std::array<unsigned char, 32> secret{};
    size_t secretLen = secret.size();
    if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) <= 0)
    {
        return std::nullopt;
    }
    if (EVP_PKEY_decapsulate(ctx.get(), secret.data(), &secretLen, ct.data(), ct.size()) <= 0)
    {
        return std::nullopt;
    }
    return secret;
}

std::vector<unsigned char> encapsulate_generic(EVP_PKEY* anyKemKey)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, anyKemKey, nullptr), &EVP_PKEY_CTX_free);
    size_t ciphertextLen = 0;
    size_t secretLen = 0;
    if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) <= 0)
    {
        return {};
    }
    if (EVP_PKEY_encapsulate(ctx.get(), nullptr, &ciphertextLen, nullptr, &secretLen) <= 0)
    {
        return {};
    }
    std::vector<unsigned char> ciphertext(ciphertextLen);
    std::vector<unsigned char> secret(secretLen);
    EVP_PKEY_encapsulate(ctx.get(), ciphertext.data(), &ciphertextLen, secret.data(), &secretLen);
    return ciphertext;
}
