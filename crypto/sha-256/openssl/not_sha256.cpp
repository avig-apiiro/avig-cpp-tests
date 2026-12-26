// OpenSSL false-positive traps for SHA-256. Every symbol here contains "sha256", "SHA256" or "256" but is either a
// different algorithm, a combined signature/cipher-suite name owned by another label, or not an algorithm use.
//
// Expected EncryptionAlgorithm usages:
//   SHA-224 (not SHA-256) | sha224_shares_sha256_ctx | SHA224_Init / SHA224_Update / SHA224_Final on SHA256_CTX | -
//   SHA-224               | sha224_getter            | EVP_sha224                                  | -
//   SHA-512/256           | sha512_256_getter        | EVP_sha512_256                              | -
//   SHA-512/256           | sha512_256_by_name       | EVP_MD_fetch(..., "SHA2-512/256", ...)      | -
//   SHA3-256              | sha3_256_by_name         | EVP_MD_fetch(..., "SHA3-256", ...)          | -
//   AES                   | stitched_aes_hmac_sha256 | EVP_aes_128_cbc_hmac_sha256                 | -
//   RSA                   | rsa_sha256_signature_name| EVP_get_digestbyname("RSA-SHA256")          | -
// Expected NOT detected (as SHA-256):
//   SHA224_Init(SHA256_CTX *)                | SHA-224; the context type is shared, do not match on SHA256_CTX
//   EVP_sha224 / EVP_sha512_256 / EVP_sha3_256 | other algorithms in the same family
//   "SHA2-256/192" (also "SHA-256/192", "SHA256-192") | truncated SHA-256 (OpenSSL 3.4+), a separate digest; anchored regex excludes it
//   "SHA2-512/256", "SHA512-256", "SHA-512/256" | SHA-512/256 (LIM label "SHA-512/256")
//   "SHA3-256"                               | SHA3-256 (label "SHA3-256")
//   EVP_aes_128_cbc_hmac_sha256              | stitched AES-CBC + HMAC-SHA256 cipher; owned by the AES config
//   "RSA-SHA256", "sha256WithRSAEncryption"  | RSA signature names (Node.RsaSignature.json maps RSA-SHA256 to RSA)
//   NID_sha256WithRSAEncryption, NID_ecdsa_with_SHA256 | combined signature NIDs; RSA / ECDSA labels
//   NID_hmacWithSHA256 compared to a PKCS#5 PRF id | comparison, not a use
//   EVP_MD_is_a(md, "SHA2-256")              | query about an existing digest, not a use
//   EVP_MD_get_type(md) == NID_sha256        | comparison, not a use
//   SHA256_DIGEST_LENGTH                     | size constant only
//   "ECDHE-RSA-AES128-SHA256", "TLS_AES_128_GCM_SHA256" | TLS cipher-suite strings (TLS config, not a hash call)
//   sha256_checksum field, "SHA256SUMS" file name, "x-amz-content-sha256" header | identifiers/strings, not API uses

#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#include <cstring>
#include <string>
#include <vector>

void sha224_shares_sha256_ctx(const std::string &data, unsigned char out[SHA224_DIGEST_LENGTH])
{
    SHA256_CTX ctx;
    SHA224_Init(&ctx);
    SHA224_Update(&ctx, data.data(), data.size());
    SHA224_Final(out, &ctx);
}

const EVP_MD *sha224_getter() { return EVP_sha224(); }

const EVP_MD *sha512_256_getter() { return EVP_sha512_256(); }

EVP_MD *sha512_256_by_name() { return EVP_MD_fetch(nullptr, "SHA2-512/256", nullptr); }

EVP_MD *sha256_192_by_name() { return EVP_MD_fetch(nullptr, "SHA2-256/192", nullptr); }

EVP_MD *sha3_256_by_name() { return EVP_MD_fetch(nullptr, "SHA3-256", nullptr); }

const EVP_CIPHER *stitched_aes_hmac_sha256() { return EVP_aes_128_cbc_hmac_sha256(); }

const EVP_MD *rsa_sha256_signature_name() { return EVP_get_digestbyname("RSA-SHA256"); }

bool is_rsa_sha256_signature(int sig_nid)
{
    return sig_nid == NID_sha256WithRSAEncryption || sig_nid == NID_ecdsa_with_SHA256;
}

bool is_hmac_sha256_prf(int prf_nid) { return prf_nid == NID_hmacWithSHA256; }

bool digest_is_sha256(const EVP_MD *md)
{
    return EVP_MD_is_a(md, "SHA2-256") || EVP_MD_get_type(md) == NID_sha256;
}

size_t sha256_digest_size() { return SHA256_DIGEST_LENGTH; }

void restrict_tls_ciphers(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-SHA256");
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256");
}

struct ReleaseArtifact
{
    std::string name;
    std::string sha256_checksum;
};

std::string checksum_file_name() { return "SHA256SUMS"; }

std::string aws_payload_header() { return "x-amz-content-sha256"; }

bool checksum_matches(const ReleaseArtifact &artifact, const std::string &expected_sha256)
{
    return artifact.sha256_checksum == expected_sha256;
}
