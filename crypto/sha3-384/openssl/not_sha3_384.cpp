// False-positive traps for SHA3-384 in OpenSSL 3.x. Nothing in this file should produce an EncryptionAlgorithm usage
// with algorithm "SHA3-384" (other labels may legitimately match; noted per line).
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   EVP_sha384 / "SHA-384" / "SHA384" / "SHA2-384" / OSSL_DIGEST_NAME_SHA2_384 | SHA-384 (SHA-2; label SHA-384). All
//                                              four strings resolve to SHA2-384 in libcrypto 3.5.2. "SHA-384" differs from
//                                              "SHA3-384" by one character - a regex like SHA-?3?-?384 is wrong
//   NID_sha384 / SN_sha384 / LN_sha384         | SHA-384 identifiers
//   EVP_MD_fetch(..., "KECCAK-384", ...)       | Keccak-384 (pre-FIPS padding 0x01), OpenSSL 3.2+; not SHA3-384 (no LIM label)
//   EVP_shake256 + 48-byte EVP_DigestFinalXOF  | SHAKE256 with a 384-bit output (label SHAKE256)
//   EVP_sha3_256 / EVP_sha3_512 / "SHA3-512"   | other SHA3 sizes (labels SHA3-256 / SHA3-512)
//   "SHA3_384" / "SHA-3-384"                   | rejected by EVP_MD_fetch (returns NULL) - not a use; anchored regex skips it
//   "RSA-SHA3-384" (EVP_get_digestbyname)      | resolves to SHA3-384 but is the RSA signature name (RSA label)
//   NID_RSA_SHA3_384 / NID_ecdsa_with_SHA3_384 / NID_dsa_with_SHA3_384 | signature OIDs (signature labels)
//   NID_hmac_sha3_384 / LN_hmac_sha3_384       | PKCS#5 PRF / HMAC OID compared, not used to compute
//   EVP_MD_is_a(md, "SHA3-384")                | comparison, not a use
//   EVP_MD_get_type(md) == NID_sha3_384        | comparison, not a use
//   "P-384" / NID_secp384r1 / "secp384r1"      | the NIST P-384 curve (EC label), "384" is the field size, not a hash
//   OPENSSL_NO_SHA3 (#ifdef)                   | build macro

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include <cstring>
#include <string>
#include <vector>

const EVP_MD *sha2_384_getter()
{
    return EVP_sha384();
}

EVP_MD *sha2_384_names(int which)
{
    switch (which) {
    case 0:
        return EVP_MD_fetch(nullptr, "SHA-384", nullptr);
    case 1:
        return EVP_MD_fetch(nullptr, "SHA384", nullptr);
    case 2:
        return EVP_MD_fetch(nullptr, "SHA2-384", nullptr);
    default:
        return EVP_MD_fetch(nullptr, OSSL_DIGEST_NAME_SHA2_384, nullptr);
    }
}

const EVP_MD *sha2_384_by_nid()
{
    return EVP_get_digestbynid(NID_sha384);
}

std::vector<unsigned char> keccak384(const std::string &data)
{
    EVP_MD *md = EVP_MD_fetch(nullptr, "KECCAK-384", nullptr);
    std::vector<unsigned char> out(48);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    EVP_MD_free(md);
    return out;
}

std::vector<unsigned char> shake256_48(const std::string &data)
{
    std::vector<unsigned char> out(48);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinalXOF(ctx, out.data(), out.size());
    EVP_MD_CTX_free(ctx);
    return out;
}

const EVP_MD *other_sha3_sizes(bool big)
{
    return big ? EVP_sha3_512() : EVP_sha3_256();
}

EVP_MD *other_sha3_name()
{
    return EVP_MD_fetch(nullptr, "SHA3-512", nullptr);
}

EVP_MD *rejected_spellings(bool underscore)
{
    // Both return NULL in OpenSSL 3.5.2.
    return EVP_MD_fetch(nullptr, underscore ? "SHA3_384" : "SHA-3-384", nullptr);
}

const EVP_MD *rsa_signature_name()
{
    return EVP_get_digestbyname("RSA-SHA3-384");
}

bool is_sha3_signature_nid(int nid)
{
    return nid == NID_RSA_SHA3_384 || nid == NID_ecdsa_with_SHA3_384 || nid == NID_dsa_with_SHA3_384;
}

bool is_hmac_sha3_prf(const char *ln)
{
    return std::strcmp(ln, LN_hmac_sha3_384) == 0 || OBJ_sn2nid(ln) == NID_hmac_sha3_384;
}

bool is_sha3_384(const EVP_MD *md)
{
    return EVP_MD_is_a(md, "SHA3-384") || EVP_MD_get_type(md) == NID_sha3_384;
}

EVP_PKEY *generate_p384_key()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384");
}

EC_KEY *legacy_p384_key()
{
    return EC_KEY_new_by_curve_name(NID_secp384r1);
}

#ifndef OPENSSL_NO_SHA3
[[maybe_unused]] constexpr bool kHaveSha3 = true;
#else
[[maybe_unused]] constexpr bool kHaveSha3 = false;
#endif
