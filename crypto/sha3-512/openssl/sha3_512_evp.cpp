// OpenSSL 3.x EVP digest API. SHA3-512 is in the default provider (and the FIPS provider). OpenSSL has NO low-level
// SHA3 API (no SHA3_512() / SHA3_512_Init in openssl/sha.h) - SHA3-512 is only reachable through EVP.
// Names accepted by EVP_MD_fetch are case-insensitive: "SHA3-512" (canonical; also SN_sha3_512 /
// OSSL_DIGEST_NAME_SHA3_512), "sha3-512" (LN_sha3_512), OID "2.16.840.1.101.3.4.2.10". Rejected (NULL): "SHA3_512",
// "SHA3512", "SHA-3-512", "SHA-3(512)", "SHA-3", "SHA3" (verified against libcrypto 3.5.2).
// EVP_get_digestbyname additionally resolves the RSA signature names "RSA-SHA3-512" /
// "id-rsassa-pkcs1-v1_5-with-sha3-512" to SHA3-512, but those strings belong to the RSA label (see not_sha3_512.cpp).
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | sha3_512_digest_oneshot        | EVP_sha3_512                                  | CryptoFunction=digest
//   SHA3-512 | sha3_512_digest_streaming      | EVP_sha3_512 (auto variable)                  | CryptoFunction=digest
//   SHA3-512 | fetch_sha3_512                 | EVP_MD_fetch(..., "SHA3-512", ...)            | CryptoFunction=digest
//   SHA3-512 | fetch_sha3_512_lower           | EVP_MD_fetch(..., "sha3-512", ...)            | CryptoFunction=digest
//   SHA3-512 | fetch_sha3_512_by_oid          | EVP_MD_fetch(..., "2.16.840.1.101.3.4.2.10", ...) | CryptoFunction=digest
//   SHA3-512 | fetch_sha3_512_core_name_macro | EVP_MD_fetch(..., OSSL_DIGEST_NAME_SHA3_512, ...) | CryptoFunction=digest
//   SHA3-512 | sha3_512_by_name               | EVP_get_digestbyname("SHA3-512")              | CryptoFunction=digest
//   SHA3-512 | sha3_512_by_name_ln_macro      | EVP_get_digestbyname(LN_sha3_512)             | CryptoFunction=digest
//   SHA3-512 | sha3_512_by_nid                | EVP_get_digestbynid(NID_sha3_512)             | CryptoFunction=digest
//   SHA3-512 | sha3_512_quick_digest          | EVP_Q_digest(..., "SHA3-512", ...)            | CryptoFunction=digest
//   SHA3-512 | sha3_512_from_constant (kSha3Name) | "SHA3-512" (constexpr string later passed to EVP_MD_fetch) | CryptoFunction=digest
//   SHA3-512 | sha3_512_from_constant (FetchedMd) | EVP_MD_fetch(..., kSha3Name, ...) inside std::unique_ptr | CryptoFunction=digest
//   SHA3-512 | sha3_512_getter function pointer | EVP_sha3_512 (address taken, never called here) | CryptoFunction=digest
//   SHA3-512 | certificate_sha3_512_fingerprint | EVP_sha3_512 (argument of X509_digest)       | CryptoFunction=digest
//   SHA3-512 | sign_certificate_sha3_512      | EVP_sha3_512 (argument of X509_sign)          | CryptoFunction=digest
//   SHA3-512 | sign_with_sha3_512             | EVP_sha3_512 (argument of EVP_DigestSignInit) | CryptoFunction=digest
//   SHA3-512 | sign_with_sha3_512_by_name     | EVP_DigestSignInit_ex(..., "SHA3-512", ...)   | CryptoFunction=digest
//   SHA3-512 | rsa_pss_sha3_512_pkey_ctx      | EVP_sha3_512 x2 (EVP_PKEY_CTX_set_signature_md, EVP_PKEY_CTX_set_rsa_mgf1_md) | CryptoFunction=digest
//   SHA3-512 | rsa_oaep_sha3_512              | EVP_sha3_512 (argument of EVP_PKEY_CTX_set_rsa_oaep_md) | CryptoFunction=digest
//   SHA3-512 | rsa_oaep_sha3_512_by_name      | EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA3-512", nullptr) | CryptoFunction=digest
//   SHA3-512 | sha3_512_bio_filter            | EVP_sha3_512 (argument of BIO_set_md)         | CryptoFunction=digest
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex | generic plumbing; the EVP_MD argument decides
//   EVP_MD_CTX_new / EVP_MD_free                       | generic
//   EVP_PKEY_CTX_set_rsa_padding(..., RSA_PKCS1_PSS_PADDING) | RSA padding, not a hash
//   "provider=default"                                 | property query, not an algorithm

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

namespace
{
struct MdCtxDeleter
{
    void operator()(EVP_MD_CTX *ctx) const { EVP_MD_CTX_free(ctx); }
};

struct MdDeleter
{
    void operator()(EVP_MD *md) const { EVP_MD_free(md); }
};

using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;
using FetchedMd = std::unique_ptr<EVP_MD, MdDeleter>;

std::vector<unsigned char> digest_with(const EVP_MD *md, const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex(ctx.get(), md, nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    out.resize(len);
    return out;
}
} // namespace

std::vector<unsigned char> sha3_512_digest_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha3_512(), nullptr);
    out.resize(len);
    return out;
}

std::vector<unsigned char> sha3_512_digest_streaming(const std::string &data)
{
    auto md = EVP_sha3_512();
    return digest_with(md, data);
}

std::vector<unsigned char> fetch_sha3_512(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "SHA3-512", nullptr));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> fetch_sha3_512_lower(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "sha3-512", "provider=default"));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> fetch_sha3_512_by_oid(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "2.16.840.1.101.3.4.2.10", nullptr));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> fetch_sha3_512_core_name_macro(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, OSSL_DIGEST_NAME_SHA3_512, nullptr));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> sha3_512_by_name(const std::string &data)
{
    return digest_with(EVP_get_digestbyname("SHA3-512"), data);
}

std::vector<unsigned char> sha3_512_by_name_ln_macro(const std::string &data)
{
    return digest_with(EVP_get_digestbyname(LN_sha3_512), data);
}

std::vector<unsigned char> sha3_512_by_nid(const std::string &data)
{
    return digest_with(EVP_get_digestbynid(NID_sha3_512), data);
}

std::vector<unsigned char> sha3_512_quick_digest(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    EVP_Q_digest(nullptr, "SHA3-512", nullptr, data.data(), data.size(), out.data(), &len);
    out.resize(len);
    return out;
}

constexpr const char *kSha3Name = "SHA3-512";

std::vector<unsigned char> sha3_512_from_constant(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, kSha3Name, nullptr));
    return digest_with(md.get(), data);
}

using DigestGetter = const EVP_MD *(*)();
DigestGetter sha3_512_getter = &EVP_sha3_512;

std::vector<unsigned char> certificate_sha3_512_fingerprint(const X509 *cert)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    X509_digest(cert, EVP_sha3_512(), out.data(), &len);
    out.resize(len);
    return out;
}

bool sign_certificate_sha3_512(X509 *cert, EVP_PKEY *issuer_key)
{
    return X509_sign(cert, issuer_key, EVP_sha3_512()) > 0;
}

std::vector<unsigned char> sign_with_sha3_512(EVP_PKEY *key, const std::string &msg)
{
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha3_512(), nullptr, key);
    size_t len = 0;
    EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    std::vector<unsigned char> sig(len);
    EVP_DigestSign(ctx.get(), sig.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    sig.resize(len);
    return sig;
}

std::vector<unsigned char> sign_with_sha3_512_by_name(EVP_PKEY *key, const std::string &msg)
{
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestSignInit_ex(ctx.get(), nullptr, "SHA3-512", nullptr, nullptr, key, nullptr);
    size_t len = 0;
    EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    std::vector<unsigned char> sig(len);
    EVP_DigestSign(ctx.get(), sig.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    sig.resize(len);
    return sig;
}

bool rsa_pss_sha3_512_pkey_ctx(EVP_PKEY *key, const unsigned char digest[64], std::vector<unsigned char> &sig)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_sign_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING);
    EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha3_512());
    EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha3_512());
    size_t len = 0;
    EVP_PKEY_sign(ctx, nullptr, &len, digest, 64);
    sig.resize(len);
    const bool ok = EVP_PKEY_sign(ctx, sig.data(), &len, digest, 64) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool rsa_oaep_sha3_512(EVP_PKEY *key, const std::string &plain, std::vector<unsigned char> &out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha3_512());
    size_t len = 0;
    EVP_PKEY_encrypt(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(plain.data()), plain.size());
    out.resize(len);
    const bool ok = EVP_PKEY_encrypt(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(plain.data()),
                                     plain.size()) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool rsa_oaep_sha3_512_by_name(EVP_PKEY *key, const std::string &plain, std::vector<unsigned char> &out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA3-512", nullptr);
    size_t len = 0;
    EVP_PKEY_encrypt(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(plain.data()), plain.size());
    out.resize(len);
    const bool ok = EVP_PKEY_encrypt(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(plain.data()),
                                     plain.size()) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

BIO *sha3_512_bio_filter(BIO *sink)
{
    BIO *md_bio = BIO_new(BIO_f_md());
    BIO_set_md(md_bio, EVP_sha3_512());
    return BIO_push(md_bio, sink);
}
