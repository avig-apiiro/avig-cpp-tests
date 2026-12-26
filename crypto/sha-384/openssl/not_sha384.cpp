// False-positive traps for OpenSSL SHA-384 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-384)
// Expected NOT detected:
//   EVP_sha512 / SHA512 / SHA512_Init                  | SHA-512 (same SHA512_CTX, same compression function, different IV and length)
//   EVP_sha512_224 / EVP_sha512_256                    | SHA-512/224, SHA-512/256 (truncated SHA-512 variants)
//   EVP_MD_fetch(..., "SHA2-512/224" | "SHA512-224", ...) | same by name
//   EVP_sha3_384 / EVP_MD_fetch(..., "SHA3-384", ...)  | SHA3-384: contains "384" and "SHA"; regex must not be `SHA.?384` unanchored
//   EVP_MD_fetch(..., "KECCAK-384", ...)               | Keccak-384 (pre-standard SHA3 padding)
//   EVP_get_digestbyname("RSA-SHA3-384")               | resolves to SHA3-384, not SHA-384
//   SHA512_CTX on its own                              | context type shared by SHA-384 and SHA-512
//   X509_get_signature_nid(...) == NID_sha384WithRSAEncryption / NID_ecdsa_with_SHA384 | signature-NID inspection, no hashing
//   OBJ_nid2sn(NID_sha384)                             | name lookup only
//   SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") | TLS 1.3 suite selection (TLS CBOM, not EncryptionAlgorithm)
//   SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES256-GCM-SHA384") | TLS 1.2 cipher string (TLS CBOM)
//   SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA384")     | TLS signature-algorithm preference (TLS CBOM)
//   EC_KEY_new_by_curve_name(NID_secp384r1) / "P-384"  | the P-384 curve (EC label); "384" is the field size, not SHA-384
//   SHA384_DIGEST_LENGTH                               | constant
//   EVP_MD_fetch(..., "SHA256", ...) into `sha384`     | variable named sha384 holding SHA-256
//   sha384_of / Record::sha384 / "sha384-" SRI prefix  | identifiers and strings that merely contain "sha384"

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <string>

const EVP_MD *sha512_digest()
{
    return EVP_sha512();
}

void sha512_lowlevel(const unsigned char *data, size_t len, unsigned char out[SHA512_DIGEST_LENGTH])
{
    SHA512_CTX ctx;
    SHA512_Init(&ctx);
    SHA512_Update(&ctx, data, len);
    SHA512_Final(out, &ctx);
}

unsigned char *sha512_oneshot(const unsigned char *data, size_t len, unsigned char out[SHA512_DIGEST_LENGTH])
{
    return SHA512(data, len, out);
}

const EVP_MD *sha512_224_digest()
{
    return EVP_sha512_224();
}

const EVP_MD *sha512_256_digest()
{
    return EVP_sha512_256();
}

EVP_MD *sha512_224_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA2-512/224", nullptr);
}

const EVP_MD *sha512_224_by_legacy_name()
{
    return EVP_get_digestbyname("SHA512-224");
}

const EVP_MD *sha3_384_digest()
{
    return EVP_sha3_384();
}

EVP_MD *sha3_384_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA3-384", nullptr);
}

EVP_MD *keccak_384_by_name()
{
    return EVP_MD_fetch(nullptr, "KECCAK-384", nullptr);
}

const EVP_MD *sha3_384_by_signature_alias()
{
    return EVP_get_digestbyname("RSA-SHA3-384");
}

size_t shared_context_size()
{
    return sizeof(SHA512_CTX);
}

bool is_sha384_rsa_signed(const X509 *cert)
{
    return X509_get_signature_nid(cert) == NID_sha384WithRSAEncryption;
}

bool is_sha384_ecdsa_signed(const X509 *cert)
{
    return X509_get_signature_nid(cert) == NID_ecdsa_with_SHA384;
}

const char *sha384_short_name()
{
    return OBJ_nid2sn(NID_sha384);
}

void tls13_suites(SSL_CTX *ctx)
{
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
}

void tls12_ciphers(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384");
}

void tls_sigalgs(SSL_CTX *ctx)
{
    SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA384:RSA-PSS+SHA384");
}

EC_KEY *p384_key()
{
    return EC_KEY_new_by_curve_name(NID_secp384r1);
}

EVP_PKEY *p384_keygen()
{
    return EVP_EC_gen("P-384");
}

size_t sha384_size()
{
    return SHA384_DIGEST_LENGTH;
}

EVP_MD *misnamed()
{
    EVP_MD *sha384 = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    return sha384;
}

struct Record {
    std::string name;
    std::string sha384;
};

std::string sha384_of(const Record &record)
{
    return record.sha384;
}

std::string subresource_integrity_prefix()
{
    return "sha384-";
}
