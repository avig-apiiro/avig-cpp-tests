// BoringSSL ML-KEM (google/boringssl main, Dec 2026). Two API layers, both name the parameter set IN THE SYMBOL:
//   1. <openssl/mlkem.h>: MLKEM768_* / MLKEM1024_* functions and structs. BoringSSL has NO ML-KEM-512.
//   2. <openssl/evp.h> (2025+): EVP_pkey_ml_kem_768() / EVP_pkey_ml_kem_1024() key algorithms and
//      EVP_kem_ml_kem_768() / EVP_kem_ml_kem_1024() KEM objects; EVP_PKEY_ML_KEM_768 / _1024 key ids.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | raw_keygen_768        | MLKEM768_generate_key            | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | raw_keygen_768        | MLKEM768_public_from_private     | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | raw_from_seed_1024    | MLKEM1024_private_key_from_seed  | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | raw_encap_768         | MLKEM768_parse_public_key        | ParameterSet=ML-KEM-768
//   ML-KEM | raw_encap_768         | MLKEM768_encap                   | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   ML-KEM | raw_decap_768         | MLKEM768_decap                   | ParameterSet=ML-KEM-768 CryptoFunction=decapsulate
//   ML-KEM | raw_marshal_1024      | MLKEM1024_marshal_public_key     | ParameterSet=ML-KEM-1024
//   ML-KEM | raw_encap_decap_1024  | MLKEM1024_encap / MLKEM1024_decap | ParameterSet=ML-KEM-1024 CryptoFunction=encapsulate|decapsulate
//   ML-KEM | MlKem768Pair (class)  | struct MLKEM768_private_key / MLKEM768_public_key members | ParameterSet=ML-KEM-768 (type use; optional)
//   ML-KEM | evp_keygen_768        | EVP_pkey_ml_kem_768 (arg of EVP_PKEY_generate_from_alg) | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | evp_import_1024       | EVP_pkey_ml_kem_1024 (arg of EVP_PKEY_from_raw_public_key) | ParameterSet=ML-KEM-1024
//   ML-KEM | evp_from_seed_768     | EVP_pkey_ml_kem_768 (arg of EVP_PKEY_from_private_seed) | ParameterSet=ML-KEM-768
//   ML-KEM | evp_kem_encap_768     | EVP_kem_ml_kem_768 (arg of EVP_KEM_encap)  | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   ML-KEM | evp_kem_decap_1024    | EVP_kem_ml_kem_1024 (arg of EVP_KEM_decap) | ParameterSet=ML-KEM-1024 CryptoFunction=decapsulate
//   ML-KEM | kAlgGetter            | EVP_pkey_ml_kem_768 as a function pointer (no call) | ParameterSet=ML-KEM-768
//   ML-KEM | is_ml_kem_768         | EVP_PKEY_ML_KEM_768 (compared with EVP_PKEY_id) | ParameterSet=ML-KEM-768 (type guard; optional)
// Expected NOT detected:
//   EVP_PKEY_generate_from_alg / EVP_PKEY_from_raw_public_key / EVP_PKEY_from_private_seed | generic; the alg argument decides
//   EVP_KEM_encap / EVP_KEM_decap / EVP_PKEY_encapsulate / EVP_PKEY_decapsulate           | generic; X-Wing and DHKEM use them too
//   MLKEM768_PUBLIC_KEY_BYTES / MLKEM768_CIPHERTEXT_BYTES / MLKEM_SHARED_SECRET_BYTES      | size constants only

#include <openssl/bytestring.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/mlkem.h>

#include <array>
#include <cstdint>
#include <optional>
#include <vector>

struct MlKem768Pair
{
    MLKEM768_private_key priv;
    MLKEM768_public_key pub;
};

std::array<uint8_t, MLKEM768_PUBLIC_KEY_BYTES> raw_keygen_768(MlKem768Pair& pair)
{
    std::array<uint8_t, MLKEM768_PUBLIC_KEY_BYTES> encoded{};
    uint8_t seed[MLKEM_SEED_BYTES];
    MLKEM768_generate_key(encoded.data(), seed, &pair.priv);
    MLKEM768_public_from_private(&pair.pub, &pair.priv);
    return encoded;
}

bool raw_from_seed_1024(const std::vector<uint8_t>& seed, MLKEM1024_private_key* out)
{
    return MLKEM1024_private_key_from_seed(out, seed.data(), seed.size()) == 1;
}

std::optional<std::array<uint8_t, MLKEM_SHARED_SECRET_BYTES>> raw_encap_768(const std::vector<uint8_t>& peerKey,
                                                                            std::vector<uint8_t>& ciphertextOut)
{
    CBS cbs;
    CBS_init(&cbs, peerKey.data(), peerKey.size());
    MLKEM768_public_key pub;
    if (!MLKEM768_parse_public_key(&pub, &cbs))
    {
        return std::nullopt;
    }
    std::array<uint8_t, MLKEM_SHARED_SECRET_BYTES> secret{};
    ciphertextOut.resize(MLKEM768_CIPHERTEXT_BYTES);
    MLKEM768_encap(ciphertextOut.data(), secret.data(), &pub);
    return secret;
}

std::optional<std::array<uint8_t, MLKEM_SHARED_SECRET_BYTES>> raw_decap_768(const MlKem768Pair& pair,
                                                                            const std::vector<uint8_t>& ciphertext)
{
    std::array<uint8_t, MLKEM_SHARED_SECRET_BYTES> secret{};
    if (!MLKEM768_decap(secret.data(), ciphertext.data(), ciphertext.size(), &pair.priv))
    {
        return std::nullopt;
    }
    return secret;
}

std::vector<uint8_t> raw_marshal_1024(const MLKEM1024_public_key& pub)
{
    CBB cbb;
    uint8_t* out = nullptr;
    size_t outLen = 0;
    std::vector<uint8_t> result;
    if (CBB_init(&cbb, MLKEM1024_PUBLIC_KEY_BYTES) && MLKEM1024_marshal_public_key(&cbb, &pub) &&
        CBB_finish(&cbb, &out, &outLen))
    {
        result.assign(out, out + outLen);
        OPENSSL_free(out);
    }
    return result;
}

bool raw_encap_decap_1024(const MLKEM1024_private_key& priv, const MLKEM1024_public_key& pub)
{
    uint8_t ciphertext[MLKEM1024_CIPHERTEXT_BYTES];
    uint8_t secretA[MLKEM_SHARED_SECRET_BYTES];
    uint8_t secretB[MLKEM_SHARED_SECRET_BYTES];
    MLKEM1024_encap(ciphertext, secretA, &pub);
    return MLKEM1024_decap(secretB, ciphertext, sizeof(ciphertext), &priv) == 1;
}

bssl::UniquePtr<EVP_PKEY> evp_keygen_768()
{
    return bssl::UniquePtr<EVP_PKEY>(EVP_PKEY_generate_from_alg(EVP_pkey_ml_kem_768()));
}

bssl::UniquePtr<EVP_PKEY> evp_import_1024(const std::vector<uint8_t>& raw)
{
    return bssl::UniquePtr<EVP_PKEY>(EVP_PKEY_from_raw_public_key(EVP_pkey_ml_kem_1024(), raw.data(), raw.size()));
}

bssl::UniquePtr<EVP_PKEY> evp_from_seed_768(const std::vector<uint8_t>& seed)
{
    auto key = bssl::UniquePtr<EVP_PKEY>(EVP_PKEY_from_private_seed(EVP_pkey_ml_kem_768(), seed.data(), seed.size()));
    return key;
}

std::vector<uint8_t> evp_kem_encap_768(const EVP_PKEY* peer, std::vector<uint8_t>& secretOut)
{
    const EVP_KEM* kem = EVP_kem_ml_kem_768();
    std::vector<uint8_t> ciphertext(EVP_KEM_ciphertext_len(kem));
    secretOut.resize(EVP_KEM_secret_len(kem));
    if (!EVP_KEM_encap(kem, ciphertext.data(), ciphertext.size(), secretOut.data(), secretOut.size(), peer))
    {
        return {};
    }
    return ciphertext;
}

std::vector<uint8_t> evp_kem_decap_1024(const EVP_PKEY* own, const std::vector<uint8_t>& ciphertext)
{
    std::vector<uint8_t> secret(EVP_KEM_secret_len(EVP_kem_ml_kem_1024()));
    if (!EVP_KEM_decap(EVP_kem_ml_kem_1024(), secret.data(), secret.size(), ciphertext.data(), ciphertext.size(), own))
    {
        return {};
    }
    return secret;
}

using PkeyAlgGetter = const EVP_PKEY_ALG* (*)();
static const PkeyAlgGetter kAlgGetter = EVP_pkey_ml_kem_768;

bssl::UniquePtr<EVP_PKEY> keygen_via_getter()
{
    return bssl::UniquePtr<EVP_PKEY>(EVP_PKEY_generate_from_alg(kAlgGetter()));
}

bool is_ml_kem_768(const EVP_PKEY* key)
{
    return EVP_PKEY_id(key) == EVP_PKEY_ML_KEM_768;
}
