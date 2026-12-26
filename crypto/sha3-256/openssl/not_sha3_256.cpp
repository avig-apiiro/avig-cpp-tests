// False-positive traps for SHA3-256 in OpenSSL 3.x. Nothing in this file should produce an EncryptionAlgorithm usage
// with algorithm "SHA3-256" (other labels may legitimately match; noted per line).
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   EVP_MD_fetch(..., "KECCAK-256", ...)       | Keccak-256 (Ethereum, pre-FIPS padding 0x01), OpenSSL 3.2+; not SHA3-256 (no LIM label)
//   EVP_MD_fetch(..., "KECCAK-KMAC-256", ...)  | internal Keccak for KMAC256, not SHA3-256
//   EVP_MAC_fetch(..., "KMAC-256", ...)        | KMAC256 (SP 800-185), not SHA3-256
//   EVP_shake256 / EVP_MD_fetch("SHAKE-256")   | SHAKE256 XOF (label SHAKE256)
//   EVP_sha256 / "SHA2-256" / "SHA256"         | SHA-256 (label SHA-256)
//   EVP_sha512_256 / "SHA2-512/256"            | SHA-512/256 (label SHA-512/256)
//   EVP_sha3_384 / "SHA3-384"                  | SHA3-384 (label SHA3-384)
//   "SHA3_256" / "SHA-3-256"                   | rejected by EVP_MD_fetch (returns NULL) - not a use; anchored regex skips it
//   "RSA-SHA3-256" (EVP_get_digestbyname)      | resolves to SHA3-256 but is the RSA signature name (RSA label)
//   NID_RSA_SHA3_256 / NID_ecdsa_with_SHA3_256 / NID_dsa_with_SHA3_256 | signature OIDs (signature labels)
//   NID_hmac_sha3_256 / LN_hmac_sha3_256       | PKCS#5 PRF / HMAC OID compared, not used to compute
//   EVP_MD_is_a(md, "SHA3-256")                | comparison, not a use
//   EVP_MD_get_type(md) == NID_sha3_256        | comparison, not a use
//   "SLH-DSA-SHAKE-128s" / "ML-DSA-65"         | SLH-DSA / ML-DSA (built on SHAKE/SHA3 internally; their own labels)
//   OPENSSL_NO_SHA3 (#ifdef)                   | build macro

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include <cstring>
#include <string>
#include <vector>

std::vector<unsigned char> ethereum_keccak256(const std::string &data)
{
    EVP_MD *md = EVP_MD_fetch(nullptr, "KECCAK-256", nullptr);
    std::vector<unsigned char> out(32);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    EVP_MD_free(md);
    return out;
}

EVP_MD *fetch_kmac_keccak()
{
    return EVP_MD_fetch(nullptr, "KECCAK-KMAC-256", nullptr);
}

EVP_MAC *fetch_kmac256()
{
    return EVP_MAC_fetch(nullptr, "KMAC-256", nullptr);
}

std::vector<unsigned char> shake256_64(const std::string &data)
{
    std::vector<unsigned char> out(64);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinalXOF(ctx, out.data(), out.size());
    EVP_MD_CTX_free(ctx);
    return out;
}

EVP_MD *fetch_shake256_by_name()
{
    return EVP_MD_fetch(nullptr, "SHAKE-256", nullptr);
}

const EVP_MD *other_256_bit_digests(int which)
{
    if (which == 0) {
        return EVP_sha256();
    }
    if (which == 1) {
        return EVP_sha512_256();
    }
    return EVP_sha3_384();
}

EVP_MD *other_names(int which)
{
    if (which == 0) {
        return EVP_MD_fetch(nullptr, "SHA2-256", nullptr);
    }
    if (which == 1) {
        return EVP_MD_fetch(nullptr, "SHA2-512/256", nullptr);
    }
    return EVP_MD_fetch(nullptr, "SHA3-384", nullptr);
}

EVP_MD *rejected_spellings(bool underscore)
{
    // Both return NULL in OpenSSL 3.5.2.
    return EVP_MD_fetch(nullptr, underscore ? "SHA3_256" : "SHA-3-256", nullptr);
}

const EVP_MD *rsa_signature_name()
{
    return EVP_get_digestbyname("RSA-SHA3-256");
}

bool is_sha3_signature_nid(int nid)
{
    return nid == NID_RSA_SHA3_256 || nid == NID_ecdsa_with_SHA3_256 || nid == NID_dsa_with_SHA3_256;
}

bool is_hmac_sha3_prf(const char *ln)
{
    return std::strcmp(ln, LN_hmac_sha3_256) == 0 || OBJ_sn2nid(ln) == NID_hmac_sha3_256;
}

bool is_sha3_256(const EVP_MD *md)
{
    return EVP_MD_is_a(md, "SHA3-256") || EVP_MD_get_type(md) == NID_sha3_256;
}

EVP_PKEY *generate_post_quantum(bool slh)
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, slh ? "SLH-DSA-SHAKE-128s" : "ML-DSA-65");
}

#ifndef OPENSSL_NO_SHA3
[[maybe_unused]] constexpr bool kHaveSha3 = true;
#else
[[maybe_unused]] constexpr bool kHaveSha3 = false;
#endif
