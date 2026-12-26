// OpenSSL 3.x EVP digest API. SHA-512 is in the *default* (and FIPS) provider. Names accepted by EVP_MD_fetch /
// EVP_get_digestbyname are case-insensitive in 3.x: "SHA2-512" (canonical, OSSL_DIGEST_NAME_SHA2_512), "SHA-512",
// "SHA512" (SN_sha512), "sha512" (LN_sha512), OID "2.16.840.1.101.3.4.2.3". EVP_get_digestbyname (not EVP_MD_fetch)
// also resolves the signature names "RSA-SHA512" / "sha512WithRSAEncryption" to the SHA-512 digest (all verified
// against libcrypto 3.5.2). TRAP: "SHA512-224" / "SHA512-256" (and SN_sha512_224 / SN_sha512_256) are the truncated
// variants SHA-512/224 and SHA-512/256 - every name regex must end in `512$`.
// BoringSSL / LibreSSL / OpenSSL 1.1.1: EVP_sha512() and EVP_get_digestbyname (case-sensitive "SHA512" / "sha512")
// only; BoringSSL's EVP_MD_fetch is a compat wrapper over EVP_get_digestbyname.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_digest_oneshot        | EVP_sha512                                    | CryptoFunction=digest
//   SHA-512 | sha512_digest_streaming      | EVP_sha512 (auto variable)                    | CryptoFunction=digest
//   SHA-512 | fetch_sha512                 | EVP_MD_fetch(..., "SHA2-512", ...)            | CryptoFunction=digest
//   SHA-512 | fetch_sha512_dashed          | EVP_MD_fetch(..., "SHA-512", ...)             | CryptoFunction=digest
//   SHA-512 | fetch_sha512_lower           | EVP_MD_fetch(..., "sha512", ...)              | CryptoFunction=digest
//   SHA-512 | fetch_sha512_by_oid          | EVP_MD_fetch(..., "2.16.840.1.101.3.4.2.3", ...) | CryptoFunction=digest
//   SHA-512 | fetch_sha512_core_name_macro | EVP_MD_fetch(..., OSSL_DIGEST_NAME_SHA2_512, ...) | CryptoFunction=digest
//   SHA-512 | sha512_by_name               | EVP_get_digestbyname("SHA512")                | CryptoFunction=digest
//   SHA-512 | sha512_by_name_sn_macro      | EVP_get_digestbyname(SN_sha512)               | CryptoFunction=digest
//   SHA-512 | sha512_by_name_ln_macro      | EVP_get_digestbyname(LN_sha512)               | CryptoFunction=digest
//   SHA-512 | sha512_by_signature_alias    | EVP_get_digestbyname("RSA-SHA512")            | CryptoFunction=digest (stretch; rare)
//   SHA-512 | sha512_by_nid                | EVP_get_digestbynid(NID_sha512)               | CryptoFunction=digest
//   SHA-512 | sha512_quick_digest          | EVP_Q_digest(..., "SHA512", ...)              | CryptoFunction=digest
//   SHA-512 | sha512_from_constant (kSha512Name) | "SHA2-512" (constexpr string later passed to EVP_MD_fetch) | CryptoFunction=digest
//   SHA-512 | sha512_from_constant (FetchedSha512) | EVP_MD_fetch(..., kSha512Name, ...) inside std::unique_ptr | CryptoFunction=digest
//   SHA-512 | sha512_getter function pointer | EVP_sha512 (address taken, never called here) | CryptoFunction=digest
//   SHA-512 | APP_DIGEST macro             | EVP_sha512 inside a #define, expanded in certificate_sha512_fingerprint | CryptoFunction=digest
//   SHA-512 | certificate_sha512_fingerprint | EVP_sha512 (argument of X509_digest, via macro) | CryptoFunction=digest
//   SHA-512 | sign_certificate_sha512      | EVP_sha512 (argument of X509_sign)            | CryptoFunction=digest
//   SHA-512 | ecdsa_p521_sign              | EVP_sha512 (argument of EVP_DigestSignInit)   | CryptoFunction=digest
//   SHA-512 | sign_with_sha512_by_name     | EVP_DigestSignInit_ex(..., "SHA2-512", ...)   | CryptoFunction=digest
//   SHA-512 | rsa_pss_sha512_pkey_ctx      | EVP_sha512 (args of EVP_PKEY_CTX_set_signature_md and _set_rsa_mgf1_md) | CryptoFunction=digest
//   SHA-512 | rsa_oaep_sha512              | EVP_sha512 (args of EVP_PKEY_CTX_set_rsa_oaep_md and _set_rsa_mgf1_md) | CryptoFunction=digest
//   SHA-512 | rsa_oaep_sha512_by_name      | EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA512", ...) and set_rsa_mgf1_md_name(ctx, "SHA-512", ...) | CryptoFunction=digest
//   SHA-512 | sha512_bio_filter            | EVP_sha512 (argument of BIO_set_md)           | CryptoFunction=digest
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex | generic plumbing; the EVP_MD argument decides
//   EVP_MD_CTX_new / EVP_MD_free                       | generic
//   EVP_PKEY_CTX_set_rsa_padding(RSA_PKCS1_PSS_PADDING / RSA_PKCS1_OAEP_PADDING) | RSA padding (RSA label), not a hash
//   "provider=default"                                 | property query, not an algorithm
//   NID_secp521r1 in ecdsa_p521_sign's caller          | the curve (EC label); P-521 is not "512"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <memory>
#include <string>
#include <vector>

#define APP_DIGEST EVP_sha512()

namespace {

constexpr const char *kSha512Name = "SHA2-512";

using DigestGetter = const EVP_MD *(*)();

struct EvpMdDeleter {
    void operator()(EVP_MD *md) const
    {
        EVP_MD_free(md);
    }
};

using FetchedSha512 = std::unique_ptr<EVP_MD, EvpMdDeleter>;

std::vector<unsigned char> digest_with(const EVP_MD *md, const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    out.resize(len);
    return out;
}

} // namespace

std::vector<unsigned char> sha512_digest_oneshot(const std::string &data)
{
    return digest_with(EVP_sha512(), data);
}

std::vector<unsigned char> sha512_digest_streaming(const std::vector<std::string> &chunks)
{
    auto md = EVP_sha512();
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    EVP_DigestInit_ex(ctx.get(), md, nullptr);
    for (const auto &chunk : chunks) {
        EVP_DigestUpdate(ctx.get(), chunk.data(), chunk.size());
    }
    std::vector<unsigned char> out(EVP_MD_get_size(md));
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    return out;
}

EVP_MD *fetch_sha512()
{
    return EVP_MD_fetch(nullptr, "SHA2-512", nullptr);
}

EVP_MD *fetch_sha512_dashed()
{
    return EVP_MD_fetch(nullptr, "SHA-512", "provider=default");
}

EVP_MD *fetch_sha512_lower()
{
    return EVP_MD_fetch(nullptr, "sha512", nullptr);
}

EVP_MD *fetch_sha512_by_oid()
{
    return EVP_MD_fetch(nullptr, "2.16.840.1.101.3.4.2.3", nullptr);
}

EVP_MD *fetch_sha512_core_name_macro(OSSL_LIB_CTX *libctx)
{
    return EVP_MD_fetch(libctx, OSSL_DIGEST_NAME_SHA2_512, nullptr);
}

const EVP_MD *sha512_by_name()
{
    return EVP_get_digestbyname("SHA512");
}

const EVP_MD *sha512_by_name_sn_macro()
{
    return EVP_get_digestbyname(SN_sha512);
}

const EVP_MD *sha512_by_name_ln_macro()
{
    return EVP_get_digestbyname(LN_sha512);
}

const EVP_MD *sha512_by_signature_alias()
{
    return EVP_get_digestbyname("RSA-SHA512");
}

const EVP_MD *sha512_by_nid()
{
    return EVP_get_digestbynid(NID_sha512);
}

bool sha512_quick_digest(const std::string &data, unsigned char out[64])
{
    size_t outlen = 0;
    return EVP_Q_digest(nullptr, "SHA512", nullptr, data.data(), data.size(), out, &outlen) == 1;
}

std::vector<unsigned char> sha512_from_constant(const std::string &data)
{
    FetchedSha512 md(EVP_MD_fetch(nullptr, kSha512Name, nullptr));
    return digest_with(md.get(), data);
}

DigestGetter sha512_getter()
{
    DigestGetter getter = &EVP_sha512;
    return getter;
}

std::vector<unsigned char> certificate_sha512_fingerprint(const X509 *cert)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    X509_digest(cert, APP_DIGEST, out.data(), &len);
    out.resize(len);
    return out;
}

bool sign_certificate_sha512(X509 *cert, EVP_PKEY *issuer_key)
{
    return X509_sign(cert, issuer_key, EVP_sha512()) > 0;
}

bool ecdsa_p521_sign(EVP_PKEY *p521_key, const std::string &data, std::vector<unsigned char> &sig)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha512(), nullptr, p521_key) != 1) {
        return false;
    }
    size_t siglen = 0;
    EVP_DigestSign(ctx.get(), nullptr, &siglen, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    sig.resize(siglen);
    return EVP_DigestSign(ctx.get(), sig.data(), &siglen, reinterpret_cast<const unsigned char *>(data.data()),
                          data.size()) == 1;
}

bool sign_with_sha512_by_name(EVP_PKEY *key, OSSL_LIB_CTX *libctx)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    return EVP_DigestSignInit_ex(ctx.get(), nullptr, "SHA2-512", libctx, nullptr, key, nullptr) == 1;
}

bool rsa_pss_sha512_pkey_ctx(EVP_PKEY *rsa_key, const unsigned char digest[64], std::vector<unsigned char> &sig)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(rsa_key, nullptr);
    EVP_PKEY_sign_init(pctx);
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
    EVP_PKEY_CTX_set_signature_md(pctx, EVP_sha512());
    EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha512());
    size_t siglen = 0;
    EVP_PKEY_sign(pctx, nullptr, &siglen, digest, 64);
    sig.resize(siglen);
    bool ok = EVP_PKEY_sign(pctx, sig.data(), &siglen, digest, 64) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool rsa_oaep_sha512(EVP_PKEY *key, const std::string &plain, std::vector<unsigned char> &out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha512());
    EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha512());
    size_t len = 0;
    EVP_PKEY_encrypt(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(plain.data()), plain.size());
    out.resize(len);
    bool ok = EVP_PKEY_encrypt(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(plain.data()),
                               plain.size()) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool rsa_oaep_sha512_by_name(EVP_PKEY *key)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    bool ok = EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA512", nullptr) == 1 &&
              EVP_PKEY_CTX_set_rsa_mgf1_md_name(ctx, "SHA-512", nullptr) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

BIO *sha512_bio_filter(BIO *next)
{
    BIO *md_bio = BIO_new(BIO_f_md());
    BIO_set_md(md_bio, EVP_sha512());
    return BIO_push(md_bio, next);
}
