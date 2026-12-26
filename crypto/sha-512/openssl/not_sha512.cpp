// False-positive traps for OpenSSL SHA-512 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512)
// Expected NOT detected:
//   EVP_sha384 / SHA384 / SHA384_Init                  | SHA-384 (same SHA512_CTX and compression function, different IV and length)
//   SHA512_Update / SHA512_Final in sha384_init_sha512_finish | the ctx was SHA384_Init-ed; result is SHA-384
//   EVP_sha512_224 / EVP_sha512_256                    | SHA-512/224 (no LIM label) and SHA-512/256 (label "SHA-512/256", separate research)
//   EVP_MD_fetch(..., "SHA2-512/256" | "SHA-512/256" | "SHA512-256", ...) | SHA-512/256 by name; a regex `SHA-?512` without `$` matches these
//   EVP_get_digestbyname("SHA512-224") / SN_sha512_224 / SN_sha512_256 / NID_sha512_256 | same; SN_sha512_256 starts with "SN_sha512"
//   EVP_sha3_512 / EVP_MD_fetch(..., "SHA3-512", ...)  | SHA3-512: regex must not be `SHA.?512` or `Sha\w*512`
//   EVP_MD_fetch(..., "KECCAK-512", ...)               | Keccak-512
//   EVP_get_digestbyname("RSA-SHA3-512")               | resolves to SHA3-512
//   EVP_blake2b512 / EVP_MD_fetch(..., "BLAKE2B-512", ...) | BLAKE2b with a 512-bit output
//   EVP_PKEY_Q_keygen(..., "ED25519") / EVP_PKEY_ED25519 / EVP_DigestSignInit(..., nullptr md, ..., ed25519_key) | Ed25519 hashes with SHA-512 internally, but the code never names it; EdDSA label
//   OSSL_SIGNATURE_PARAM_INSTANCE "Ed25519ph"          | pre-hash Ed25519 (SHA-512 inside the provider); EdDSA label
//   SHA512_CTX on its own                              | context type shared by SHA-384 and SHA-512
//   X509_get_signature_nid(...) == NID_sha512WithRSAEncryption / NID_ecdsa_with_SHA512 | signature-NID inspection, no hashing
//   OBJ_nid2sn(NID_sha512)                             | name lookup only
//   SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA512:RSA-PSS+SHA512") | TLS signature-algorithm preference (TLS CBOM)
//   EC_KEY_new_by_curve_name(NID_secp521r1) / "P-521"  | the P-521 curve (EC label); 521, not 512
//   EVP_PKEY_CTX_set_rsa_padding(..., RSA_PKCS1_OAEP_PADDING) without an md | OAEP defaults to SHA-1, not SHA-512
//   SHA512_DIGEST_LENGTH / EVP_MAX_MD_SIZE             | constants
//   EVP_MD_fetch(..., "SHA256", ...) into `sha512`     | variable named sha512 holding SHA-256
//   sha512_of / Record::sha512 / "sha512-" SRI prefix  | identifiers and strings that merely contain "sha512"

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <memory>
#include <string>
#include <vector>

const EVP_MD *sha384_digest()
{
    return EVP_sha384();
}

unsigned char *sha384_oneshot(const unsigned char *data, size_t len, unsigned char out[SHA384_DIGEST_LENGTH])
{
    return SHA384(data, len, out);
}

void sha384_init_sha512_finish(const unsigned char *data, size_t len, unsigned char out[SHA512_DIGEST_LENGTH])
{
    SHA512_CTX ctx;
    SHA384_Init(&ctx);
    SHA512_Update(&ctx, data, len);
    SHA512_Final(out, &ctx);
}

const EVP_MD *sha512_224_digest()
{
    return EVP_sha512_224();
}

const EVP_MD *sha512_256_digest()
{
    return EVP_sha512_256();
}

EVP_MD *sha512_256_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA2-512/256", nullptr);
}

EVP_MD *sha512_256_by_dashed_name()
{
    return EVP_MD_fetch(nullptr, "SHA-512/256", nullptr);
}

EVP_MD *sha512_256_by_core_name()
{
    return EVP_MD_fetch(nullptr, OSSL_DIGEST_NAME_SHA2_512_256, nullptr);
}

const EVP_MD *sha512_256_by_legacy_name()
{
    return EVP_get_digestbyname("SHA512-256");
}

const EVP_MD *sha512_224_by_legacy_name()
{
    return EVP_get_digestbyname("SHA512-224");
}

const EVP_MD *sha512_224_by_sn_macro()
{
    return EVP_get_digestbyname(SN_sha512_224);
}

const EVP_MD *sha512_256_by_sn_macro()
{
    return EVP_get_digestbyname(SN_sha512_256);
}

const EVP_MD *sha512_256_by_nid()
{
    return EVP_get_digestbynid(NID_sha512_256);
}

const EVP_MD *sha3_512_digest()
{
    return EVP_sha3_512();
}

EVP_MD *sha3_512_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA3-512", nullptr);
}

EVP_MD *keccak_512_by_name()
{
    return EVP_MD_fetch(nullptr, "KECCAK-512", nullptr);
}

const EVP_MD *sha3_512_by_signature_alias()
{
    return EVP_get_digestbyname("RSA-SHA3-512");
}

const EVP_MD *blake2b_512_digest()
{
    return EVP_blake2b512();
}

EVP_MD *blake2b_512_by_name()
{
    return EVP_MD_fetch(nullptr, "BLAKE2B-512", nullptr);
}

EVP_PKEY *ed25519_keygen()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
}

EVP_PKEY *ed25519_keygen_by_id()
{
    EVP_PKEY *key = nullptr;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_keygen(pctx, &key);
    EVP_PKEY_CTX_free(pctx);
    return key;
}

bool ed25519_sign(EVP_PKEY *ed25519_key, const std::string &msg, std::vector<unsigned char> &sig)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, ed25519_key);
    size_t len = 0;
    EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    sig.resize(len);
    return EVP_DigestSign(ctx.get(), sig.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()),
                          msg.size()) == 1;
}

bool ed25519ph_sign_init(EVP_PKEY *ed25519_key)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    char instance[] = "Ed25519ph";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, instance, 0),
        OSSL_PARAM_construct_end(),
    };
    return EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, ed25519_key, params) == 1;
}

size_t shared_context_size()
{
    return sizeof(SHA512_CTX);
}

bool is_sha512_rsa_signed(const X509 *cert)
{
    return X509_get_signature_nid(cert) == NID_sha512WithRSAEncryption;
}

bool is_sha512_ecdsa_signed(const X509 *cert)
{
    return X509_get_signature_nid(cert) == NID_ecdsa_with_SHA512;
}

const char *sha512_short_name()
{
    return OBJ_nid2sn(NID_sha512);
}

void tls_sigalgs(SSL_CTX *ctx)
{
    SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA512:RSA-PSS+SHA512:ed25519");
}

EC_KEY *p521_key()
{
    return EC_KEY_new_by_curve_name(NID_secp521r1);
}

EVP_PKEY *p521_keygen()
{
    return EVP_EC_gen("P-521");
}

bool rsa_oaep_default_md(EVP_PKEY *key)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    bool ok = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

size_t sha512_size()
{
    return SHA512_DIGEST_LENGTH + EVP_MAX_MD_SIZE;
}

EVP_MD *misnamed()
{
    EVP_MD *sha512 = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    return sha512;
}

struct Record {
    std::string name;
    std::string sha512;
};

std::string sha512_of(const Record &record)
{
    return record.sha512;
}

std::string subresource_integrity_prefix()
{
    return "sha512-";
}
