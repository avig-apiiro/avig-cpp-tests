// SHA-512 inside HMAC and key derivation. Every other LIM language labels these SHA-512 (Go hmac.New(sha512.New)
// and hkdf.*(sha512.New); Node createHmac/pbkdf2/hkdf("sha512"); Python hmac.new/pbkdf2_hmac with sha512;
// Rust Hmac<Sha512>, ring HMAC_SHA512; Java Mac "HmacSHA512" and SecretKeyFactory "PBKDF2WithHmacSHA512";
// .NET HMACSHA512 with CryptoFunction=mac). In OpenSSL the digest is either the EVP_sha512() getter (already caught by
// the getter rule) or the string passed as a MAC/KDF *parameter* (OSSL_MAC_PARAM_DIGEST / OSSL_KDF_PARAM_DIGEST =
// "digest") or as the digest-name argument (arg 3) of EVP_Q_mac. HMAC-SHA512 is JWT "HS512"; PBKDF2-HMAC-SHA512 is
// the usual password-hash choice (OWASP: 210000 iterations). OpenSSL has no PKCS5_PBKDF2_HMAC_SHA512 shortcut
// (only PKCS5_PBKDF2_HMAC_SHA1). Strings "sha512", "SHA-512", "SHA2-512" all verified for EVP_Q_mac / HKDF / PBKDF2.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | hmac_sha512_oneshot          | EVP_sha512 (argument of HMAC)                     | CryptoFunction=mac
//   SHA-512 | hmac_sha512_legacy_ctx       | EVP_sha512 (argument of HMAC_Init_ex)             | CryptoFunction=mac
//   SHA-512 | hmac_sha512_evp_mac          | OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA2-512", 0) | CryptoFunction=mac
//   SHA-512 | hmac_sha512_quick            | EVP_Q_mac(..., "HMAC", nullptr, "sha512", ...)    | CryptoFunction=mac
//   SHA-512 | hmac_sha512_pkey             | EVP_sha512 (argument of EVP_DigestSignInit with an EVP_PKEY_HMAC key) | CryptoFunction=mac (statically looks like a signature; digest/unset acceptable)
//   SHA-512 | hkdf_sha512_pkey_ctx         | EVP_sha512 (argument of EVP_PKEY_CTX_set_hkdf_md) | CryptoFunction unset (KDF)
//   SHA-512 | hkdf_sha512_evp_kdf          | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA-512", 0) | CryptoFunction unset (KDF)
//   SHA-512 | pbkdf2_hmac_sha512           | EVP_sha512 (argument of PKCS5_PBKDF2_HMAC)        | CryptoFunction unset (KDF)
//   SHA-512 | pbkdf2_sha512_evp_kdf        | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "sha512", 0) | CryptoFunction unset (KDF)
//   SHA-512 | pbes2_prf_hmac_sha512        | NID_hmacWithSHA512 (prf_nid argument of PKCS5_pbe2_set_iv) | CryptoFunction unset (KDF; stretch, rare)
// Expected NOT detected:
//   EVP_aes_256_cbc in pbes2_prf_hmac_sha512 | AES (label AES), not SHA-512
//   EVP_MAC_fetch(..., "HMAC", ...)     | the MAC is HMAC; the hash is only in the "digest" param
//   EVP_KDF_fetch(..., "HKDF" | "PBKDF2", ...) | same, hash is in the param
//   EVP_PKEY_HMAC / EVP_PKEY_new_raw_private_key | key type, no hash

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include <memory>
#include <string>
#include <vector>

std::vector<unsigned char> hmac_sha512_oneshot(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha512(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(msg.data()),
         msg.size(), out.data(), &len);
    out.resize(len);
    return out;
}

void hmac_sha512_legacy_ctx(const std::string &key, const std::string &msg, unsigned char out[64])
{
    HMAC_CTX *ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key.data(), static_cast<int>(key.size()), EVP_sha512(), nullptr);
    HMAC_Update(ctx, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    unsigned int len = 0;
    HMAC_Final(ctx, out, &len);
    HMAC_CTX_free(ctx);
}

std::vector<unsigned char> hmac_sha512_evp_mac(const std::string &key, const std::string &msg)
{
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), &EVP_MAC_free);
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), &EVP_MAC_CTX_free);
    char digest_name[] = "SHA2-512";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_MAC_init(ctx.get(), reinterpret_cast<const unsigned char *>(key.data()), key.size(), params);
    EVP_MAC_update(ctx.get(), reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    EVP_MAC_final(ctx.get(), out.data(), &len, out.size());
    out.resize(len);
    return out;
}

bool hmac_sha512_quick(const std::string &key, const std::string &msg, unsigned char out[64])
{
    size_t outlen = 0;
    return EVP_Q_mac(nullptr, "HMAC", nullptr, "sha512", nullptr, key.data(), key.size(),
                     reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out, 64, &outlen) != nullptr;
}

bool hmac_sha512_pkey(const std::string &key, const std::string &msg, std::vector<unsigned char> &tag)
{
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, nullptr,
                                                  reinterpret_cast<const unsigned char *>(key.data()), key.size());
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha512(), nullptr, pkey);
    size_t len = 0;
    EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    tag.resize(len);
    bool ok = EVP_DigestSign(ctx.get(), tag.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()),
                             msg.size()) == 1;
    EVP_PKEY_free(pkey);
    return ok;
}

bool hkdf_sha512_pkey_ctx(const std::string &secret, const std::string &salt, unsigned char out[64])
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    EVP_PKEY_derive_init(pctx);
    EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha512());
    EVP_PKEY_CTX_set1_hkdf_key(pctx, reinterpret_cast<const unsigned char *>(secret.data()),
                               static_cast<int>(secret.size()));
    EVP_PKEY_CTX_set1_hkdf_salt(pctx, reinterpret_cast<const unsigned char *>(salt.data()),
                                static_cast<int>(salt.size()));
    size_t outlen = 64;
    bool ok = EVP_PKEY_derive(pctx, out, &outlen) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool hkdf_sha512_evp_kdf(std::string secret, unsigned char out[64])
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    char md_name[] = "SHA-512";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret.data(), secret.size()),
        OSSL_PARAM_construct_end(),
    };
    bool ok = EVP_KDF_derive(kctx, out, 64, params) == 1;
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ok;
}

bool pbkdf2_hmac_sha512(const std::string &password, const std::string &salt, unsigned char out[64])
{
    return PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                             reinterpret_cast<const unsigned char *>(salt.data()), static_cast<int>(salt.size()),
                             210000, EVP_sha512(), 64, out) == 1;
}

bool pbkdf2_sha512_evp_kdf(std::string password, std::string salt, unsigned char out[64])
{
    std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "PBKDF2", nullptr), &EVP_KDF_free);
    std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> kctx(EVP_KDF_CTX_new(kdf.get()), &EVP_KDF_CTX_free);
    char md_name[] = "sha512";
    unsigned int iterations = 210000;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password.data(), password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_end(),
    };
    return EVP_KDF_derive(kctx.get(), out, 64, params) == 1;
}

X509_ALGOR *pbes2_prf_hmac_sha512(unsigned char salt[16])
{
    return PKCS5_pbe2_set_iv(EVP_aes_256_cbc(), 600000, salt, 16, nullptr, NID_hmacWithSHA512);
}
