// OpenSSL 3.x EVP digest API. SHA-1 lives in the *default* provider (and the FIPS provider). Names accepted by
// EVP_MD_fetch / EVP_get_digestbyname are case-insensitive: "SHA1", "SHA-1", "SSL3-SHA1", OID "1.3.14.3.2.26".
// "SHA" is NOT accepted (it was SHA-0 in OpenSSL <= 1.0.2, see not_sha1.cpp). EVP_get_digestbyname (not EVP_MD_fetch)
// additionally resolves the signature names "RSA-SHA1", "RSA-SHA1-2", "sha1WithRSAEncryption" to the SHA-1 digest
// (all verified against libcrypto 3.5.2).
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_digest_oneshot           | EVP_sha1                                       | CryptoFunction=digest
//   SHA-1 | sha1_digest_streaming         | EVP_sha1 (auto variable)                       | CryptoFunction=digest
//   SHA-1 | fetch_sha1                    | EVP_MD_fetch(..., "SHA1", ...)                 | CryptoFunction=digest
//   SHA-1 | fetch_sha1_dashed_lower       | EVP_MD_fetch(..., "sha-1", ...)                | CryptoFunction=digest
//   SHA-1 | fetch_sha1_ssl3_alias         | EVP_MD_fetch(..., "SSL3-SHA1", ...)            | CryptoFunction=digest
//   SHA-1 | fetch_sha1_by_oid             | EVP_MD_fetch(..., "1.3.14.3.2.26", ...)        | CryptoFunction=digest
//   SHA-1 | fetch_sha1_core_name_macro    | EVP_MD_fetch(..., OSSL_DIGEST_NAME_SHA1, ...)  | CryptoFunction=digest
//   SHA-1 | sha1_by_name                  | EVP_get_digestbyname("sha1")                   | CryptoFunction=digest
//   SHA-1 | sha1_by_name_sn_macro         | EVP_get_digestbyname(SN_sha1)                  | CryptoFunction=digest
//   SHA-1 | sha1_by_signature_alias       | EVP_get_digestbyname("RSA-SHA1")               | CryptoFunction=digest (stretch; rare)
//   SHA-1 | sha1_by_nid                   | EVP_get_digestbynid(NID_sha1)                  | CryptoFunction=digest
//   SHA-1 | sha1_quick_digest             | EVP_Q_digest(..., "SHA1", ...)                 | CryptoFunction=digest
//   SHA-1 | sha1_from_constant (kSha1Name) | "SHA-1" (constexpr string later passed to EVP_MD_fetch) | CryptoFunction=digest
//   SHA-1 | sha1_from_constant (FetchedSha1) | EVP_MD_fetch(..., kSha1Name, ...) inside std::unique_ptr | CryptoFunction=digest
//   SHA-1 | sha1_getter function pointer  | EVP_sha1 (address taken, never called here)    | CryptoFunction=digest
//   SHA-1 | APP_FINGERPRINT_MD macro      | EVP_sha1 inside a #define, expanded in certificate_sha1_fingerprint | CryptoFunction=digest
//   SHA-1 | certificate_sha1_fingerprint  | EVP_sha1 (argument of X509_digest, via macro)  | CryptoFunction=digest
//   SHA-1 | ocsp_cert_id_sha1             | EVP_sha1 (argument of OCSP_cert_to_id)         | CryptoFunction=digest
//   SHA-1 | sign_with_sha1                | EVP_sha1 (argument of EVP_DigestSignInit)      | CryptoFunction=digest
//   SHA-1 | sign_with_sha1_by_name        | EVP_DigestSignInit_ex(..., "SHA1", ...)        | CryptoFunction=digest
//   SHA-1 | rsa_oaep_sha1                 | EVP_sha1 (argument of EVP_PKEY_CTX_set_rsa_oaep_md) | CryptoFunction=digest
//   SHA-1 | rsa_oaep_sha1_by_name         | EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA1", ...) and set_rsa_mgf1_md_name | CryptoFunction=digest
//   SHA-1 | sha1_bio_filter               | EVP_sha1 (argument of BIO_set_md)              | CryptoFunction=digest
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex | generic plumbing; the EVP_MD argument decides
//   EVP_MD_CTX_new / EVP_MD_free                       | generic
//   EVP_PKEY_CTX_set_rsa_padding(..., RSA_PKCS1_OAEP_PADDING) | OAEP defaults to SHA-1 when no md is set, but the
//                                                        code does not name it (implicit; see RESEARCH.md)
//   "provider=default"                                 | property query, not an algorithm

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/ocsp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <memory>
#include <string>
#include <vector>

#define APP_FINGERPRINT_MD EVP_sha1()

namespace
{
struct MdDeleter
{
    void operator()(EVP_MD *md) const { EVP_MD_free(md); }
};
using FetchedMd = std::unique_ptr<EVP_MD, MdDeleter>;

std::vector<unsigned char> digest_with(const EVP_MD *md, const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    out.resize(len);
    return out;
}
} // namespace

std::vector<unsigned char> sha1_digest_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha1(), nullptr);
    out.resize(len);
    return out;
}

std::vector<unsigned char> sha1_digest_streaming(const std::vector<std::string> &chunks)
{
    auto md = EVP_sha1();
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    EVP_DigestInit_ex(ctx.get(), md, nullptr);
    for (const auto &chunk : chunks)
    {
        EVP_DigestUpdate(ctx.get(), chunk.data(), chunk.size());
    }
    std::vector<unsigned char> out(EVP_MD_get_size(md));
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    return out;
}

std::vector<unsigned char> fetch_sha1(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "SHA1", nullptr));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> fetch_sha1_dashed_lower(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "sha-1", "provider=default"));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> fetch_sha1_ssl3_alias(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "SSL3-SHA1", nullptr));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> fetch_sha1_by_oid(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "1.3.14.3.2.26", nullptr));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> fetch_sha1_core_name_macro(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, OSSL_DIGEST_NAME_SHA1, nullptr));
    return digest_with(md.get(), data);
}

std::vector<unsigned char> sha1_by_name(const std::string &data)
{
    return digest_with(EVP_get_digestbyname("sha1"), data);
}

std::vector<unsigned char> sha1_by_name_sn_macro(const std::string &data)
{
    return digest_with(EVP_get_digestbyname(SN_sha1), data);
}

std::vector<unsigned char> sha1_by_signature_alias(const std::string &data)
{
    return digest_with(EVP_get_digestbyname("RSA-SHA1"), data);
}

std::vector<unsigned char> sha1_by_nid(const std::string &data)
{
    return digest_with(EVP_get_digestbynid(NID_sha1), data);
}

bool sha1_quick_digest(const std::string &data, unsigned char out[20])
{
    size_t outlen = 0;
    return EVP_Q_digest(nullptr, "SHA1", nullptr, data.data(), data.size(), out, &outlen) == 1;
}

constexpr const char *kSha1Name = "SHA-1";

std::vector<unsigned char> sha1_from_constant(const std::string &data)
{
    FetchedMd md{EVP_MD_fetch(nullptr, kSha1Name, nullptr)};
    return digest_with(md.get(), data);
}

using DigestGetter = const EVP_MD *(*)();
DigestGetter sha1_getter = EVP_sha1;

std::vector<unsigned char> certificate_sha1_fingerprint(const X509 *cert)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    X509_digest(cert, APP_FINGERPRINT_MD, out.data(), &len);
    out.resize(len);
    return out;
}

OCSP_CERTID *ocsp_cert_id_sha1(const X509 *subject, const X509 *issuer)
{
    return OCSP_cert_to_id(EVP_sha1(), subject, issuer);
}

bool sign_with_sha1(EVP_PKEY *key, const std::string &msg, std::vector<unsigned char> &sig)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha1(), nullptr, key);
    size_t len = 0;
    EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    sig.resize(len);
    return EVP_DigestSign(ctx.get(), sig.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()),
                          msg.size()) == 1;
}

bool sign_with_sha1_by_name(EVP_PKEY *key, const std::string &msg, std::vector<unsigned char> &sig)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit_ex(ctx, nullptr, "SHA1", nullptr, nullptr, key, nullptr);
    size_t len = 0;
    EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    sig.resize(len);
    bool ok = EVP_DigestSign(ctx, sig.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()),
                             msg.size()) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

bool rsa_oaep_sha1(EVP_PKEY *key, const std::string &plain, std::vector<unsigned char> &out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha1());
    size_t len = 0;
    EVP_PKEY_encrypt(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(plain.data()), plain.size());
    out.resize(len);
    bool ok = EVP_PKEY_encrypt(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(plain.data()),
                               plain.size()) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool rsa_oaep_sha1_by_name(EVP_PKEY *key, const std::string &plain, std::vector<unsigned char> &out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA1", nullptr);
    EVP_PKEY_CTX_set_rsa_mgf1_md_name(ctx, "SHA1", nullptr);
    size_t len = 0;
    EVP_PKEY_encrypt(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(plain.data()), plain.size());
    out.resize(len);
    bool ok = EVP_PKEY_encrypt(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(plain.data()),
                               plain.size()) == 1;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

BIO *sha1_bio_filter(BIO *sink)
{
    BIO *md_bio = BIO_new(BIO_f_md());
    BIO_set_md(md_bio, EVP_sha1());
    return BIO_push(md_bio, sink);
}
