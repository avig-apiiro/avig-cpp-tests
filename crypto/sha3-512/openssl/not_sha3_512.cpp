// False-positive traps for SHA3-512 in OpenSSL 3.x. Nothing in this file should produce an EncryptionAlgorithm usage
// with algorithm "SHA3-512" (other labels may legitimately match; noted per line).
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   EVP_MD_fetch(..., "KECCAK-512", ...)       | Keccak-512 (pre-FIPS padding 0x01, the ethash/Ethash PoW hash), OpenSSL 3.2+; not SHA3-512 (no LIM label).
//                                              "abc" -> SHA3-512 b751850b..., Keccak-512 18587dc2... (libcrypto 3.5.2)
//   EVP_MD_fetch(..., "KECCAK-KMAC-256", ...)  | internal Keccak for KMAC256, not SHA3-512
//   EVP_MAC_fetch(..., "KMAC-256", ...)        | KMAC256 (SP 800-185), not SHA3-512
//   EVP_shake256 / EVP_MD_fetch("SHAKE-256")   | SHAKE256 XOF, even with a 64-byte (512-bit) output (label SHAKE256)
//   EVP_sha512 / "SHA2-512" / "SHA512"         | SHA-512 (label SHA-512)
//   EVP_sha512_256 / "SHA2-512/256"            | SHA-512/256 (label SHA-512/256)
//   EVP_sha3_384 / EVP_sha3_256 / "SHA3-384"   | other SHA3 sizes (labels SHA3-384 / SHA3-256)
//   EVP_blake2b512 / "BLAKE2B-512"            | BLAKE2b-512, same 64-byte digest (no LIM label today)
//   "SHA3_512" / "SHA-3-512" / "SHA-3"         | rejected by EVP_MD_fetch (returns NULL) - not a use; anchored regex skips it
//   "RSA-SHA3-512" (EVP_get_digestbyname)      | resolves to SHA3-512 but is the RSA signature name (RSA label)
//   NID_RSA_SHA3_512 / NID_ecdsa_with_SHA3_512 / NID_dsa_with_SHA3_512 | signature OIDs (signature labels)
//   NID_hmac_sha3_512 / LN_hmac_sha3_512       | PKCS#5 PRF / HMAC OID compared, not used to compute
//   EVP_MD_is_a(md, "SHA3-512")                | comparison, not a use
//   EVP_MD_get_type(md) == NID_sha3_512        | comparison, not a use
//   "SLH-DSA-SHAKE-128s" / "ML-DSA-65"         | SLH-DSA / ML-DSA (built on SHAKE/SHA3 internally; their own labels)
//   OPENSSL_NO_SHA3 (#ifdef)                   | build macro
//   EVP_PKEY_ED448 / "ED448"                  | Ed448 hashes with SHAKE256, not SHA3-512 (EdDSA, not a SHA3-512 use)

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include <cstring>
#include <string>
#include <vector>

std::vector<unsigned char> ethash_keccak512(const std::string &data)
{
    EVP_MD *md = EVP_MD_fetch(nullptr, "KECCAK-512", nullptr);
    std::vector<unsigned char> out(64);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    EVP_MD_free(md);
    return out;
}

EVP_MD *fetch_kmac_keccak()
{
    return EVP_MD_fetch(nullptr, "KECCAK-KMAC-256", nullptr);
}

EVP_MAC *fetch_kmac512()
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

const EVP_MD *other_64_byte_and_sha3_digests(int which)
{
    if (which == 0) {
        return EVP_sha512();
    }
    if (which == 1) {
        return EVP_sha512_256();
    }
    if (which == 2) {
        return EVP_blake2b512();
    }
    if (which == 3) {
        return EVP_sha3_256();
    }
    return EVP_sha3_384();
}

EVP_MD *other_names(int which)
{
    if (which == 0) {
        return EVP_MD_fetch(nullptr, "SHA2-512", nullptr);
    }
    if (which == 1) {
        return EVP_MD_fetch(nullptr, "SHA2-512/256", nullptr);
    }
    if (which == 2) {
        return EVP_MD_fetch(nullptr, "BLAKE2B-512", nullptr);
    }
    return EVP_MD_fetch(nullptr, "SHA3-384", nullptr);
}

EVP_MD *rejected_spellings(int which)
{
    // All three return NULL in OpenSSL 3.5.2 ("SHA-3" is Botan's spelling of SHA3-512, not OpenSSL's).
    if (which == 0) {
        return EVP_MD_fetch(nullptr, "SHA3_512", nullptr);
    }
    if (which == 1) {
        return EVP_MD_fetch(nullptr, "SHA-3-512", nullptr);
    }
    return EVP_MD_fetch(nullptr, "SHA-3", nullptr);
}

const EVP_MD *rsa_signature_name()
{
    return EVP_get_digestbyname("RSA-SHA3-512");
}

bool is_sha3_signature_nid(int nid)
{
    return nid == NID_RSA_SHA3_512 || nid == NID_ecdsa_with_SHA3_512 || nid == NID_dsa_with_SHA3_512;
}

bool is_hmac_sha3_prf(const char *ln)
{
    return std::strcmp(ln, LN_hmac_sha3_512) == 0 || OBJ_sn2nid(ln) == NID_hmac_sha3_512;
}

bool is_sha3_512(const EVP_MD *md)
{
    return EVP_MD_is_a(md, "SHA3-512") || EVP_MD_get_type(md) == NID_sha3_512;
}

EVP_PKEY *generate_post_quantum(bool slh)
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, slh ? "SLH-DSA-SHAKE-128s" : "ML-DSA-65");
}

EVP_PKEY *generate_ed448()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "ED448");
}

#ifndef OPENSSL_NO_SHA3
[[maybe_unused]] constexpr bool kHaveSha3 = true;
#else
[[maybe_unused]] constexpr bool kHaveSha3 = false;
#endif
