// OpenSSL 3.x EVP digest API. MD5 lives in the *default* provider (no legacy provider needed). Names accepted by
// EVP_MD_fetch / EVP_get_digestbyname are case-insensitive in 3.x: "MD5", "SSL3-MD5", OID "1.2.840.113549.2.5".
// EVP_get_digestbyname (not EVP_MD_fetch) additionally resolves the signature names "RSA-MD5" / "md5WithRSAEncryption"
// to the MD5 digest (verified against libcrypto 3.5.2).
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_digest_oneshot            | EVP_md5                                     | CryptoFunction=digest
//   MD5 | md5_digest_streaming          | EVP_md5 (auto variable)                     | CryptoFunction=digest
//   MD5 | fetch_md5                     | EVP_MD_fetch(..., "MD5", ...)               | CryptoFunction=digest
//   MD5 | fetch_md5_mixed_case          | EVP_MD_fetch(..., "Md5", ...)               | CryptoFunction=digest
//   MD5 | fetch_md5_ssl3_alias          | EVP_MD_fetch(..., "SSL3-MD5", ...)          | CryptoFunction=digest
//   MD5 | fetch_md5_by_oid              | EVP_MD_fetch(..., "1.2.840.113549.2.5", ...)| CryptoFunction=digest
//   MD5 | fetch_md5_core_name_macro     | EVP_MD_fetch(..., OSSL_DIGEST_NAME_MD5, ...)| CryptoFunction=digest
//   MD5 | md5_by_name                   | EVP_get_digestbyname("md5")                 | CryptoFunction=digest
//   MD5 | md5_by_name_sn_macro          | EVP_get_digestbyname(SN_md5)                | CryptoFunction=digest
//   MD5 | md5_by_signature_alias        | EVP_get_digestbyname("RSA-MD5")             | CryptoFunction=digest (stretch; rare)
//   MD5 | md5_by_nid                    | EVP_get_digestbynid(NID_md5)                | CryptoFunction=digest
//   MD5 | md5_quick_digest              | EVP_Q_digest(..., "MD5", ...)               | CryptoFunction=digest
//   MD5 | md5_from_constant (kMd5Name)  | "MD5" (constexpr string later passed to EVP_MD_fetch) | CryptoFunction=digest
//   MD5 | md5_from_constant (FetchedMd5) | EVP_MD_fetch(..., kMd5Name, ...) inside std::unique_ptr | CryptoFunction=digest
//   MD5 | md5_getter function pointer   | EVP_md5 (address taken, never called here)  | CryptoFunction=digest
//   MD5 | certificate_md5_fingerprint   | EVP_md5 (argument of X509_digest)           | CryptoFunction=digest
//   MD5 | sign_with_md5                 | EVP_md5 (argument of EVP_DigestSignInit)    | CryptoFunction=digest
//   MD5 | sign_with_md5_by_name         | EVP_DigestSignInit_ex(..., "MD5", ...)      | CryptoFunction=digest
//   MD5 | md5_bio_filter                | EVP_md5 (argument of BIO_set_md)            | CryptoFunction=digest
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex | generic plumbing; the EVP_MD argument decides
//   EVP_MD_CTX_new / EVP_MD_free                       | generic
//   "provider=default"                                 | property query, not an algorithm

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <memory>
#include <string>
#include <vector>

namespace {

constexpr const char *kMd5Name = "MD5";

using DigestGetter = const EVP_MD *(*)();

struct EvpMdDeleter {
    void operator()(EVP_MD *md) const
    {
        EVP_MD_free(md);
    }
};

using FetchedMd5 = std::unique_ptr<EVP_MD, EvpMdDeleter>;

std::vector<unsigned char> digest_with(const EVP_MD *md, const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    out.resize(len);
    return out;
}

} // namespace

std::vector<unsigned char> md5_digest_oneshot(const std::string &data)
{
    return digest_with(EVP_md5(), data);
}

std::vector<unsigned char> md5_digest_streaming(const std::vector<std::string> &chunks)
{
    auto md = EVP_md5();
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

EVP_MD *fetch_md5()
{
    return EVP_MD_fetch(nullptr, "MD5", nullptr);
}

EVP_MD *fetch_md5_mixed_case()
{
    return EVP_MD_fetch(nullptr, "Md5", "provider=default");
}

EVP_MD *fetch_md5_ssl3_alias()
{
    return EVP_MD_fetch(nullptr, "SSL3-MD5", nullptr);
}

EVP_MD *fetch_md5_by_oid()
{
    return EVP_MD_fetch(nullptr, "1.2.840.113549.2.5", nullptr);
}

EVP_MD *fetch_md5_core_name_macro(OSSL_LIB_CTX *libctx)
{
    return EVP_MD_fetch(libctx, OSSL_DIGEST_NAME_MD5, nullptr);
}

const EVP_MD *md5_by_name()
{
    return EVP_get_digestbyname("md5");
}

const EVP_MD *md5_by_name_sn_macro()
{
    return EVP_get_digestbyname(SN_md5);
}

const EVP_MD *md5_by_signature_alias()
{
    return EVP_get_digestbyname("RSA-MD5");
}

const EVP_MD *md5_by_nid()
{
    return EVP_get_digestbynid(NID_md5);
}

bool md5_quick_digest(const std::string &data, unsigned char out[16])
{
    size_t outlen = 0;
    return EVP_Q_digest(nullptr, "MD5", nullptr, data.data(), data.size(), out, &outlen) == 1;
}

std::vector<unsigned char> md5_from_constant(const std::string &data)
{
    FetchedMd5 md(EVP_MD_fetch(nullptr, kMd5Name, nullptr));
    return digest_with(md.get(), data);
}

DigestGetter md5_getter()
{
    DigestGetter getter = &EVP_md5;
    return getter;
}

std::vector<unsigned char> certificate_md5_fingerprint(const X509 *cert)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    X509_digest(cert, EVP_md5(), out.data(), &len);
    out.resize(len);
    return out;
}

bool sign_with_md5(EVP_PKEY *key, const std::string &data, std::vector<unsigned char> &sig)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_md5(), nullptr, key) != 1) {
        return false;
    }
    size_t siglen = 0;
    EVP_DigestSign(ctx.get(), nullptr, &siglen, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    sig.resize(siglen);
    return EVP_DigestSign(ctx.get(), sig.data(), &siglen, reinterpret_cast<const unsigned char *>(data.data()),
                          data.size()) == 1;
}

bool sign_with_md5_by_name(EVP_PKEY *key, OSSL_LIB_CTX *libctx)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    return EVP_DigestSignInit_ex(ctx.get(), nullptr, "MD5", libctx, nullptr, key, nullptr) == 1;
}

BIO *md5_bio_filter(BIO *next)
{
    BIO *md_bio = BIO_new(BIO_f_md());
    BIO_set_md(md_bio, EVP_md5());
    return BIO_push(md_bio, next);
}
