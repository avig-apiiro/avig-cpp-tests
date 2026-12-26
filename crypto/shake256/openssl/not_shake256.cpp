// OpenSSL 3.x false-positive traps for SHAKE256.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_xof                  | EVP_shake128                              | (SHAKE128 label, not SHAKE256)
//   SHAKE128 | fetch_shake128                | EVP_MD_fetch(..., "SHAKE-128", ...)       | (SHAKE128 label, not SHAKE256)
//   SHA3-256 | sha3_256_digest               | EVP_sha3_256                              | (SHA3-256 label, same rate 1088 as SHAKE256)
//   SHA3-512 | sha3_512_digest               | EVP_MD_fetch(..., "SHA3-512", ...)        | (SHA3-512 label, not SHAKE256)
// Expected NOT detected:
//   EVP_DigestFinalXOF / EVP_DigestSqueeze in squeeze_any_xof | generic XOF calls; the EVP_MD comes from the caller
//   EVP_MD_xof(md)                             | capability query, not a use
//   EVP_MD_is_a(md, "SHAKE256")                | comparison, not a use
//   EVP_MD_get_type(md) == NID_shake256        | comparison, not a use
//   EVP_MAC_fetch(..., "KMAC-256", ...)        | KMAC256 is a MAC built on cSHAKE256; no LIM label (no config labels KMAC)
//   EVP_MAC_fetch(..., OSSL_MAC_NAME_KMAC256, ...) | same
//   EVP_MD_fetch(..., "KECCAK-KMAC-256", ...)  | KMAC's internal Keccak XOF (master alias of "CSHAKE-KECCAK-256"), not SHAKE256
//   EVP_MD_fetch(..., OSSL_DIGEST_NAME_KECCAK_KMAC256, ...) | same
//   EVP_MD_fetch(..., "TURBOSHAKE-256", ...)   | TurboSHAKE256 (RFC 9861, 12 rounds; OpenSSL master only), different XOF
//   EVP_MD_fetch(..., "KT256", ...)            | KangarooTwelve KT256 (RFC 9861; OpenSSL master only), different XOF
//   EVP_PKEY_CTX_new_from_name(..., "SLH-DSA-SHAKE-256s", ...)               | SLH-DSA parameter set (own label)
//   EVP_PKEY_CTX_new_from_name(..., "SLH-DSA-SHAKE-256s-WITH-SHAKE256", ...) | HashSLH-DSA (own label); the trailing
//                                                                            | SHAKE256 is its prehash, inside a longer name
//   EVP_PKEY_CTX_new_from_name(..., "ML-DSA-87", ...)                        | ML-DSA (own label), uses SHAKE256 internally
//   EVP_PKEY_CTX_new_from_name(..., "ML-KEM-1024", ...)                      | ML-KEM (own label), uses SHAKE256 internally
//   EVP_PKEY_Q_keygen(..., "ED448") / EVP_PKEY_ED448                         | Ed448 (own label), uses SHAKE256 internally
//   EVP_MD_fetch(..., "SHAKE_256", ...) / "SHAKE256-512" / "SHAKE-256(512)"  | rejected by OpenSSL (NULL), and not matched
//                                                                            | by the anchored regex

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

bool is_shake256(const EVP_MD *md)
{
    return EVP_MD_is_a(md, "SHAKE256") || EVP_MD_get_type(md) == NID_shake256;
}

std::vector<unsigned char> shake128_xof(const std::string &data)
{
    std::vector<unsigned char> out(32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake128(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinalXOF(ctx, out.data(), out.size());
    EVP_MD_CTX_free(ctx);
    return out;
}

EVP_MD *fetch_shake128()
{
    return EVP_MD_fetch(nullptr, "SHAKE-128", nullptr);
}

std::vector<unsigned char> sha3_256_digest(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha3_256(), nullptr);
    out.resize(len);
    return out;
}

EVP_MD *sha3_512_digest()
{
    return EVP_MD_fetch(nullptr, "SHA3-512", nullptr);
}

std::vector<unsigned char> kmac256(const std::vector<unsigned char> &key, const std::string &data)
{
    EVP_MAC *mac = EVP_MAC_fetch(nullptr, "KMAC-256", nullptr);
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    std::vector<unsigned char> out(64);
    size_t outLen = 0;
    EVP_MAC_init(ctx, key.data(), key.size(), nullptr);
    EVP_MAC_update(ctx, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    EVP_MAC_final(ctx, out.data(), &outLen, out.size());
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return out;
}

EVP_MAC *kmac256_by_macro()
{
    return EVP_MAC_fetch(nullptr, OSSL_MAC_NAME_KMAC256, nullptr);
}

EVP_MD *keccak_kmac_256()
{
    EVP_MD *byMacro = EVP_MD_fetch(nullptr, OSSL_DIGEST_NAME_KECCAK_KMAC256, nullptr);
    EVP_MD_free(byMacro);
    return EVP_MD_fetch(nullptr, "KECCAK-KMAC-256", nullptr);
}

EVP_MD *turboshake256_and_kt256()
{
    EVP_MD *kt = EVP_MD_fetch(nullptr, "KT256", nullptr);
    EVP_MD_free(kt);
    return EVP_MD_fetch(nullptr, "TURBOSHAKE-256", nullptr);
}

EVP_PKEY_CTX *pqc_contexts_built_on_shake256()
{
    EVP_PKEY_CTX *slh = EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHAKE-256s", nullptr);
    EVP_PKEY_CTX_free(slh);
    EVP_PKEY_CTX *hashSlh = EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHAKE-256s-WITH-SHAKE256", nullptr);
    EVP_PKEY_CTX_free(hashSlh);
    EVP_PKEY_CTX *dsa = EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-87", nullptr);
    EVP_PKEY_CTX_free(dsa);
    return EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr);
}

EVP_PKEY *ed448_key()
{
    EVP_PKEY *byName = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED448");
    EVP_PKEY_free(byName);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, nullptr);
    EVP_PKEY *key = nullptr;
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_MD *rejected_spellings()
{
    EVP_MD *underscore = EVP_MD_fetch(nullptr, "SHAKE_256", nullptr);
    EVP_MD_free(underscore);
    EVP_MD *botanStyle = EVP_MD_fetch(nullptr, "SHAKE-256(512)", nullptr);
    EVP_MD_free(botanStyle);
    return EVP_MD_fetch(nullptr, "SHAKE256-512", nullptr);
}
