// OpenSSL 3.x EVP digest API for SHA-512/256 (FIPS 180-4 SHA-512 with its own IV, truncated to 256 bits).
// It is in the *default* (and FIPS) provider. Names accepted by EVP_MD_fetch / EVP_get_digestbyname in 3.x,
// case-insensitive (verified against libcrypto 3.5.2): "SHA2-512/256" (canonical, OSSL_DIGEST_NAME_SHA2_512_256),
// "SHA-512/256", "SHA512-256" (SN_sha512_256), "sha512-256" (LN_sha512_256), OID "2.16.840.1.101.3.4.2.6".
// Rejected: "SHA512/256", "SHA-512-256" (Botan's spelling), "SHA2-512-256", "SHA512_256", "SHA512256", "SHA512t256".
// EVP_get_digestbyname (not EVP_MD_fetch) also resolves "RSA-SHA512/256" / "sha512-256WithRSAEncryption" to it.
// OpenSSL 1.1.1 and LibreSSL: EVP_sha512_256() plus EVP_get_digestbyname("SHA512-256" | "sha512-256"), case-sensitive.
// There is NO low-level SHA512_256_Init in OpenSSL (BoringSSL / AWS-LC / wolfSSL compat only - see
// sha512_256_boringssl.cpp and ../wolfssl/).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_digest_oneshot     | EVP_sha512_256                                   | CryptoFunction=digest
//   SHA-512/256 | sha512_256_digest_streaming   | EVP_sha512_256 (auto variable)                   | CryptoFunction=digest
//   SHA-512/256 | fetch_sha512_256              | EVP_MD_fetch(..., "SHA2-512/256", ...)           | CryptoFunction=digest
//   SHA-512/256 | fetch_sha512_256_fips_name    | EVP_MD_fetch(..., "SHA-512/256", ...)            | CryptoFunction=digest
//   SHA-512/256 | fetch_sha512_256_short_name   | EVP_MD_fetch(..., "SHA512-256", ...)             | CryptoFunction=digest
//   SHA-512/256 | fetch_sha512_256_lower        | EVP_MD_fetch(..., "sha512-256", ...)             | CryptoFunction=digest
//   SHA-512/256 | fetch_sha512_256_by_oid       | EVP_MD_fetch(..., "2.16.840.1.101.3.4.2.6", ...) | CryptoFunction=digest
//   SHA-512/256 | fetch_sha512_256_core_name    | EVP_MD_fetch(..., OSSL_DIGEST_NAME_SHA2_512_256, ...) | CryptoFunction=digest
//   SHA-512/256 | sha512_256_by_name            | EVP_get_digestbyname("SHA512-256")               | CryptoFunction=digest
//   SHA-512/256 | sha512_256_by_name_sn_macro   | EVP_get_digestbyname(SN_sha512_256)              | CryptoFunction=digest
//   SHA-512/256 | sha512_256_by_name_ln_macro   | EVP_get_digestbyname(LN_sha512_256)              | CryptoFunction=digest
//   SHA-512/256 | sha512_256_by_nid             | EVP_get_digestbynid(NID_sha512_256)              | CryptoFunction=digest
//   SHA-512/256 | sha512_256_quick_digest       | EVP_Q_digest(..., "SHA2-512/256", ...)           | CryptoFunction=digest
//   SHA-512/256 | sha512_256_from_constant (kSha512_256Name) | "SHA-512/256" (constexpr string later passed to EVP_MD_fetch) | CryptoFunction=digest
//   SHA-512/256 | sha512_256_from_constant (FetchedMd)        | EVP_MD_fetch(..., kSha512_256Name, ...) inside std::unique_ptr | CryptoFunction=digest
//   SHA-512/256 | sha512_256_getter             | EVP_sha512_256 (address taken, never called here) | CryptoFunction=digest
//   SHA-512/256 | certificate_sha512_256_fingerprint | EVP_sha512_256 (argument of X509_digest)    | CryptoFunction=digest
//   SHA-512/256 | rsa_sign_sha512_256           | EVP_sha512_256 (argument of EVP_DigestSignInit)  | CryptoFunction=digest
//   SHA-512/256 | sign_with_sha512_256_by_name  | EVP_DigestSignInit_ex(..., "SHA512-256", ...)    | CryptoFunction=digest
//   SHA-512/256 | sha512_256_bio_filter         | EVP_sha512_256 (argument of BIO_set_md)          | CryptoFunction=digest
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex | generic plumbing; the EVP_MD argument decides
//   EVP_MD_CTX_new / EVP_MD_free / EVP_MD_get_size           | generic
//   EVP_PKEY_CTX_set_rsa_padding(RSA_PKCS1_PADDING)          | RSA padding (RSA label)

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

constexpr const char *kSha512_256Name = "SHA-512/256";

using DigestGetter = const EVP_MD *(*)();

struct EvpMdDeleter {
    void operator()(EVP_MD *md) const
    {
        EVP_MD_free(md);
    }
};

using FetchedMd = std::unique_ptr<EVP_MD, EvpMdDeleter>;

std::vector<unsigned char> digest_with(const EVP_MD *md, const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr);
    out.resize(len);
    return out;
}

} // namespace

std::vector<unsigned char> sha512_256_digest_oneshot(const std::string &data)
{
    return digest_with(EVP_sha512_256(), data);
}

std::vector<unsigned char> sha512_256_digest_streaming(const std::vector<std::string> &chunks)
{
    auto md = EVP_sha512_256();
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

EVP_MD *fetch_sha512_256()
{
    return EVP_MD_fetch(nullptr, "SHA2-512/256", nullptr);
}

EVP_MD *fetch_sha512_256_fips_name()
{
    return EVP_MD_fetch(nullptr, "SHA-512/256", "fips=yes");
}

EVP_MD *fetch_sha512_256_short_name()
{
    return EVP_MD_fetch(nullptr, "SHA512-256", nullptr);
}

EVP_MD *fetch_sha512_256_lower()
{
    return EVP_MD_fetch(nullptr, "sha512-256", nullptr);
}

EVP_MD *fetch_sha512_256_by_oid()
{
    return EVP_MD_fetch(nullptr, "2.16.840.1.101.3.4.2.6", nullptr);
}

EVP_MD *fetch_sha512_256_core_name(OSSL_LIB_CTX *libctx)
{
    return EVP_MD_fetch(libctx, OSSL_DIGEST_NAME_SHA2_512_256, nullptr);
}

const EVP_MD *sha512_256_by_name()
{
    return EVP_get_digestbyname("SHA512-256");
}

const EVP_MD *sha512_256_by_name_sn_macro()
{
    return EVP_get_digestbyname(SN_sha512_256);
}

const EVP_MD *sha512_256_by_name_ln_macro()
{
    return EVP_get_digestbyname(LN_sha512_256);
}

const EVP_MD *sha512_256_by_nid()
{
    return EVP_get_digestbynid(NID_sha512_256);
}

bool sha512_256_quick_digest(const std::string &data, unsigned char out[32])
{
    size_t outlen = 0;
    return EVP_Q_digest(nullptr, "SHA2-512/256", nullptr, data.data(), data.size(), out, &outlen) == 1;
}

std::vector<unsigned char> sha512_256_from_constant(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, kSha512_256Name, nullptr));
    return digest_with(md.get(), data);
}

DigestGetter sha512_256_getter()
{
    DigestGetter getter = &EVP_sha512_256;
    return getter;
}

std::vector<unsigned char> certificate_sha512_256_fingerprint(const X509 *cert)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    X509_digest(cert, EVP_sha512_256(), out.data(), &len);
    out.resize(len);
    return out;
}

bool rsa_sign_sha512_256(EVP_PKEY *rsa_key, const std::string &data, std::vector<unsigned char> &sig)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    EVP_PKEY_CTX *pctx = nullptr;
    if (EVP_DigestSignInit(ctx.get(), &pctx, EVP_sha512_256(), nullptr, rsa_key) != 1) {
        return false;
    }
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING);
    size_t siglen = 0;
    EVP_DigestSign(ctx.get(), nullptr, &siglen, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    sig.resize(siglen);
    return EVP_DigestSign(ctx.get(), sig.data(), &siglen, reinterpret_cast<const unsigned char *>(data.data()),
                          data.size()) == 1;
}

bool sign_with_sha512_256_by_name(EVP_PKEY *key, OSSL_LIB_CTX *libctx)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    return EVP_DigestSignInit_ex(ctx.get(), nullptr, "SHA512-256", libctx, nullptr, key, nullptr) == 1;
}

BIO *sha512_256_bio_filter(BIO *next)
{
    BIO *md_bio = BIO_new(BIO_f_md());
    BIO_set_md(md_bio, EVP_sha512_256());
    return BIO_push(md_bio, next);
}
