// OpenSSL 3.x EVP digest API. SHA-384 is in the *default* provider. Names accepted by EVP_MD_fetch /
// EVP_get_digestbyname are case-insensitive in 3.x: "SHA2-384" (canonical, OSSL_DIGEST_NAME_SHA2_384), "SHA-384",
// "SHA384" (SN_sha384), OID "2.16.840.1.101.3.4.2.2". EVP_get_digestbyname (not EVP_MD_fetch) also resolves the
// signature names "RSA-SHA384" / "sha384WithRSAEncryption" to the SHA-384 digest (verified against libcrypto 3.5.2).
// BoringSSL / LibreSSL / OpenSSL 1.1.1: EVP_sha384() and EVP_get_digestbyname only (no EVP_MD_fetch / EVP_Q_*).
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_digest_oneshot        | EVP_sha384                                    | CryptoFunction=digest
//   SHA-384 | sha384_digest_streaming      | EVP_sha384 (auto variable)                    | CryptoFunction=digest
//   SHA-384 | fetch_sha384                 | EVP_MD_fetch(..., "SHA2-384", ...)            | CryptoFunction=digest
//   SHA-384 | fetch_sha384_dashed          | EVP_MD_fetch(..., "SHA-384", ...)             | CryptoFunction=digest
//   SHA-384 | fetch_sha384_lower           | EVP_MD_fetch(..., "sha384", ...)              | CryptoFunction=digest
//   SHA-384 | fetch_sha384_by_oid          | EVP_MD_fetch(..., "2.16.840.1.101.3.4.2.2", ...) | CryptoFunction=digest
//   SHA-384 | fetch_sha384_core_name_macro | EVP_MD_fetch(..., OSSL_DIGEST_NAME_SHA2_384, ...) | CryptoFunction=digest
//   SHA-384 | sha384_by_name               | EVP_get_digestbyname("SHA384")                | CryptoFunction=digest
//   SHA-384 | sha384_by_name_sn_macro      | EVP_get_digestbyname(SN_sha384)               | CryptoFunction=digest
//   SHA-384 | sha384_by_name_ln_macro      | EVP_get_digestbyname(LN_sha384)               | CryptoFunction=digest
//   SHA-384 | sha384_by_signature_alias    | EVP_get_digestbyname("RSA-SHA384")            | CryptoFunction=digest (stretch; rare)
//   SHA-384 | sha384_by_nid                | EVP_get_digestbynid(NID_sha384)               | CryptoFunction=digest
//   SHA-384 | sha384_quick_digest          | EVP_Q_digest(..., "SHA384", ...)              | CryptoFunction=digest
//   SHA-384 | sha384_from_constant (kSha384Name) | "SHA2-384" (constexpr string later passed to EVP_MD_fetch) | CryptoFunction=digest
//   SHA-384 | sha384_from_constant (FetchedSha384) | EVP_MD_fetch(..., kSha384Name, ...) inside std::unique_ptr | CryptoFunction=digest
//   SHA-384 | sha384_getter function pointer | EVP_sha384 (address taken, never called here) | CryptoFunction=digest
//   SHA-384 | certificate_sha384_fingerprint | EVP_sha384 (argument of X509_digest)        | CryptoFunction=digest
//   SHA-384 | sign_certificate_sha384      | EVP_sha384 (argument of X509_sign)            | CryptoFunction=digest
//   SHA-384 | ecdsa_p384_sign              | EVP_sha384 (argument of EVP_DigestSignInit)   | CryptoFunction=digest
//   SHA-384 | sign_with_sha384_by_name     | EVP_DigestSignInit_ex(..., "SHA2-384", ...)   | CryptoFunction=digest
//   SHA-384 | rsa_pss_sha384_pkey_ctx      | EVP_sha384 (args of EVP_PKEY_CTX_set_signature_md and _set_rsa_mgf1_md) | CryptoFunction=digest
//   SHA-384 | sha384_bio_filter            | EVP_sha384 (argument of BIO_set_md)           | CryptoFunction=digest
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex | generic plumbing; the EVP_MD argument decides
//   EVP_MD_CTX_new / EVP_MD_free                       | generic
//   EVP_PKEY_CTX_set_rsa_padding(RSA_PKCS1_PSS_PADDING) | RSA padding (RSA label), not a hash
//   NID_secp384r1 / "P-384" in ecdsa_p384_sign's caller | the curve (EC label); "384" here is the field size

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

namespace {

constexpr const char *kSha384Name = "SHA2-384";

using DigestGetter = const EVP_MD *(*)();

struct EvpMdDeleter {
    void operator()(EVP_MD *md) const
    {
        EVP_MD_free(md);
    }
};

using FetchedSha384 = std::unique_ptr<EVP_MD, EvpMdDeleter>;

std::vector<unsigned char> digest_with(const EVP_MD *md, const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    out.resize(len);
    return out;
}

} // namespace

std::vector<unsigned char> sha384_digest_oneshot(const std::string &data)
{
    return digest_with(EVP_sha384(), data);
}

std::vector<unsigned char> sha384_digest_streaming(const std::vector<std::string> &chunks)
{
    auto md = EVP_sha384();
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

EVP_MD *fetch_sha384()
{
    return EVP_MD_fetch(nullptr, "SHA2-384", nullptr);
}

EVP_MD *fetch_sha384_dashed()
{
    return EVP_MD_fetch(nullptr, "SHA-384", "provider=default");
}

EVP_MD *fetch_sha384_lower()
{
    return EVP_MD_fetch(nullptr, "sha384", nullptr);
}

EVP_MD *fetch_sha384_by_oid()
{
    return EVP_MD_fetch(nullptr, "2.16.840.1.101.3.4.2.2", nullptr);
}

EVP_MD *fetch_sha384_core_name_macro(OSSL_LIB_CTX *libctx)
{
    return EVP_MD_fetch(libctx, OSSL_DIGEST_NAME_SHA2_384, nullptr);
}

const EVP_MD *sha384_by_name()
{
    return EVP_get_digestbyname("SHA384");
}

const EVP_MD *sha384_by_name_sn_macro()
{
    return EVP_get_digestbyname(SN_sha384);
}

const EVP_MD *sha384_by_name_ln_macro()
{
    return EVP_get_digestbyname(LN_sha384);
}

const EVP_MD *sha384_by_signature_alias()
{
    return EVP_get_digestbyname("RSA-SHA384");
}

const EVP_MD *sha384_by_nid()
{
    return EVP_get_digestbynid(NID_sha384);
}

bool sha384_quick_digest(const std::string &data, unsigned char out[48])
{
    size_t outlen = 0;
    return EVP_Q_digest(nullptr, "SHA384", nullptr, data.data(), data.size(), out, &outlen) == 1;
}

std::vector<unsigned char> sha384_from_constant(const std::string &data)
{
    FetchedSha384 md(EVP_MD_fetch(nullptr, kSha384Name, nullptr));
    return digest_with(md.get(), data);
}

DigestGetter sha384_getter()
{
    DigestGetter getter = &EVP_sha384;
    return getter;
}

std::vector<unsigned char> certificate_sha384_fingerprint(const X509 *cert)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    X509_digest(cert, EVP_sha384(), out.data(), &len);
    out.resize(len);
    return out;
}

bool sign_certificate_sha384(X509 *cert, EVP_PKEY *issuer_key)
{
    return X509_sign(cert, issuer_key, EVP_sha384()) > 0;
}

bool ecdsa_p384_sign(EVP_PKEY *p384_key, const std::string &data, std::vector<unsigned char> &sig)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha384(), nullptr, p384_key) != 1) {
        return false;
    }
    size_t siglen = 0;
    EVP_DigestSign(ctx.get(), nullptr, &siglen, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    sig.resize(siglen);
    return EVP_DigestSign(ctx.get(), sig.data(), &siglen, reinterpret_cast<const unsigned char *>(data.data()),
                          data.size()) == 1;
}

bool sign_with_sha384_by_name(EVP_PKEY *key, OSSL_LIB_CTX *libctx)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    return EVP_DigestSignInit_ex(ctx.get(), nullptr, "SHA2-384", libctx, nullptr, key, nullptr) == 1;
}

bool rsa_pss_sha384_pkey_ctx(EVP_PKEY *rsa_key, const unsigned char digest[48], std::vector<unsigned char> &sig)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new(rsa_key, nullptr);
    EVP_PKEY_sign_init(pctx);
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
    EVP_PKEY_CTX_set_signature_md(pctx, EVP_sha384());
    EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha384());
    size_t siglen = 0;
    EVP_PKEY_sign(pctx, nullptr, &siglen, digest, 48);
    sig.resize(siglen);
    bool ok = EVP_PKEY_sign(pctx, sig.data(), &siglen, digest, 48) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

BIO *sha384_bio_filter(BIO *next)
{
    BIO *md_bio = BIO_new(BIO_f_md());
    BIO_set_md(md_bio, EVP_sha384());
    return BIO_push(md_bio, next);
}
