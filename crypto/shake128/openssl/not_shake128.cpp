// OpenSSL 3.x false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_xof                  | EVP_shake256                              | (SHAKE256 label, not SHAKE128)
//   SHAKE256 | fetch_shake256                | EVP_MD_fetch(..., "SHAKE-256", ...)       | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | sha3_256_digest               | EVP_sha3_256                              | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   EVP_DigestFinalXOF / EVP_DigestSqueeze in squeeze_any_xof | generic XOF calls; the EVP_MD comes from the caller
//   EVP_MD_xof(md)                             | capability query, not a use
//   EVP_MD_is_a(md, "SHAKE128")                | comparison, not a use
//   EVP_MD_get_type(md) == NID_shake128        | comparison, not a use
//   EVP_MAC_fetch(..., "KMAC-128", ...)        | KMAC128 is a MAC built on cSHAKE128; no LIM label (no config labels KMAC)
//   EVP_MAC_fetch(..., OSSL_MAC_NAME_KMAC128, ...) | same
//   EVP_MD_fetch(..., "KECCAK-KMAC-128", ...)  | KMAC's internal Keccak XOF (pad 0x04), not SHAKE128
//   EVP_MD_fetch(..., "TURBOSHAKE-128", ...)   | TurboSHAKE128 (RFC 9861, 12 rounds; OpenSSL master only), different XOF
//   EVP_PKEY_CTX_new_from_name(..., "SLH-DSA-SHAKE-128s", ...) | SLH-DSA parameter set (own label), uses SHAKE internally
//   EVP_PKEY_CTX_new_from_name(..., "ML-KEM-768", ...)         | ML-KEM (own label), uses SHAKE128 internally
//   EVP_PKEY_CTX_new_from_name(..., "ML-DSA-65", ...)          | ML-DSA (own label), uses SHAKE128/256 internally
//   EVP_MD_fetch(..., "SHAKE_128", ...) / "SHAKE128-256"       | rejected by OpenSSL (NULL), and not matched by the anchored regex

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include <string>
#include <vector>

std::vector<unsigned char> squeeze_any_xof(EVP_MD_CTX *ctx, size_t outLen)
{
    std::vector<unsigned char> out(outLen);
    EVP_DigestSqueeze(ctx, out.data(), out.size());
    EVP_DigestFinalXOF(ctx, out.data(), out.size());
    return out;
}

bool is_xof(const EVP_MD *md)
{
    return EVP_MD_xof(md) == 1;
}

bool is_shake128(const EVP_MD *md)
{
    return EVP_MD_is_a(md, "SHAKE128") || EVP_MD_get_type(md) == NID_shake128;
}

std::vector<unsigned char> shake256_xof(const std::string &data)
{
    std::vector<unsigned char> out(64);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinalXOF(ctx, out.data(), out.size());
    EVP_MD_CTX_free(ctx);
    return out;
}

EVP_MD *fetch_shake256()
{
    return EVP_MD_fetch(nullptr, "SHAKE-256", nullptr);
}

std::vector<unsigned char> sha3_256_digest(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha3_256(), nullptr);
    out.resize(len);
    return out;
}

std::vector<unsigned char> kmac128(const std::vector<unsigned char> &key, const std::string &data)
{
    EVP_MAC *mac = EVP_MAC_fetch(nullptr, "KMAC-128", nullptr);
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    std::vector<unsigned char> out(32);
    size_t outLen = 0;
    EVP_MAC_init(ctx, key.data(), key.size(), nullptr);
    EVP_MAC_update(ctx, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    EVP_MAC_final(ctx, out.data(), &outLen, out.size());
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return out;
}

EVP_MAC *kmac128_by_macro()
{
    return EVP_MAC_fetch(nullptr, OSSL_MAC_NAME_KMAC128, nullptr);
}

EVP_MD *keccak_kmac_128()
{
    return EVP_MD_fetch(nullptr, "KECCAK-KMAC-128", nullptr);
}

EVP_MD *turboshake128()
{
    return EVP_MD_fetch(nullptr, "TURBOSHAKE-128", nullptr);
}

EVP_PKEY_CTX *pqc_contexts_built_on_shake()
{
    EVP_PKEY_CTX *slh = EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHAKE-128s", nullptr);
    EVP_PKEY_CTX_free(slh);
    EVP_PKEY_CTX *dsa = EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr);
    EVP_PKEY_CTX_free(dsa);
    return EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
}

EVP_MD *rejected_spellings()
{
    EVP_MD *underscore = EVP_MD_fetch(nullptr, "SHAKE_128", nullptr);
    EVP_MD_free(underscore);
    return EVP_MD_fetch(nullptr, "SHAKE128-256", nullptr);
}
