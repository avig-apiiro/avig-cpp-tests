// SHA-384 inside HMAC and key derivation. Every other LIM language labels these SHA-384 (Go hmac.New(sha512.New384)
// and hkdf.*(sha512.New384); Node createHmac/pbkdf2/hkdf("sha384"); Python hmac.new/pbkdf2_hmac with sha384;
// Rust Hmac<Sha384>, ring HMAC_SHA384; Java Mac "HmacSHA384" and SecretKeyFactory "PBKDF2WithHmacSHA384";
// .NET HMACSHA384 with CryptoFunction=mac). In OpenSSL the digest is either the EVP_sha384() getter (already caught by
// the getter rule) or the string passed as a MAC/KDF *parameter* (OSSL_MAC_PARAM_DIGEST / OSSL_KDF_PARAM_DIGEST =
// "digest") or as the digest-name argument of EVP_Q_mac. HKDF-SHA384 and TLS1-PRF-SHA384 are what TLS 1.3 / TLS 1.2
// use for the *_SHA384 cipher suites.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | hmac_sha384_oneshot          | EVP_sha384 (argument of HMAC)                     | CryptoFunction=mac
//   SHA-384 | hmac_sha384_legacy_ctx       | EVP_sha384 (argument of HMAC_Init_ex)             | CryptoFunction=mac
//   SHA-384 | hmac_sha384_evp_mac          | OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA2-384", 0) | CryptoFunction=mac
//   SHA-384 | hmac_sha384_quick            | EVP_Q_mac(..., "HMAC", nullptr, "SHA384", ...)    | CryptoFunction=mac
//   SHA-384 | hkdf_sha384_pkey_ctx         | EVP_sha384 (argument of EVP_PKEY_CTX_set_hkdf_md) | CryptoFunction unset (KDF)
//   SHA-384 | hkdf_sha384_evp_kdf          | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA-384", 0) | CryptoFunction unset (KDF)
//   SHA-384 | tls12_prf_sha384             | EVP_sha384 (argument of EVP_PKEY_CTX_set_tls1_prf_md) | CryptoFunction unset (KDF)
//   SHA-384 | pbkdf2_hmac_sha384           | EVP_sha384 (argument of PKCS5_PBKDF2_HMAC)        | CryptoFunction unset (KDF)
//   SHA-384 | pbes2_prf_hmac_sha384        | NID_hmacWithSHA384 (prf_nid argument of PKCS5_pbe2_set_iv) | CryptoFunction unset (KDF; stretch, rare)
// Expected NOT detected:
//   EVP_aes_256_cbc in pbes2_prf_hmac_sha384 | AES (label AES), not SHA-384
//   EVP_MAC_fetch(..., "HMAC", ...)     | the MAC is HMAC; the hash is only in the "digest" param
//   EVP_KDF_fetch(..., "HKDF", ...)     | same, hash is in the param
//   PKCS5_PBKDF2_HMAC_SHA1              | SHA-1, not SHA-384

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

std::vector<unsigned char> hmac_sha384_oneshot(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha384(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(msg.data()),
         msg.size(), out.data(), &len);
    out.resize(len);
    return out;
}

void hmac_sha384_legacy_ctx(const std::string &key, const std::string &msg, unsigned char out[48])
{
    HMAC_CTX *ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key.data(), static_cast<int>(key.size()), EVP_sha384(), nullptr);
    HMAC_Update(ctx, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    unsigned int len = 0;
    HMAC_Final(ctx, out, &len);
    HMAC_CTX_free(ctx);
}

std::vector<unsigned char> hmac_sha384_evp_mac(const std::string &key, const std::string &msg)
{
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), &EVP_MAC_free);
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), &EVP_MAC_CTX_free);
    char digest_name[] = "SHA2-384";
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

bool hmac_sha384_quick(const std::string &key, const std::string &msg, unsigned char out[48])
{
    size_t outlen = 0;
    return EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA384", nullptr, key.data(), key.size(),
                     reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out, 48, &outlen) != nullptr;
}

bool hkdf_sha384_pkey_ctx(const std::string &secret, const std::string &salt, unsigned char out[48])
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    EVP_PKEY_derive_init(pctx);
    EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha384());
    EVP_PKEY_CTX_set1_hkdf_key(pctx, reinterpret_cast<const unsigned char *>(secret.data()),
                               static_cast<int>(secret.size()));
    EVP_PKEY_CTX_set1_hkdf_salt(pctx, reinterpret_cast<const unsigned char *>(salt.data()),
                                static_cast<int>(salt.size()));
    size_t outlen = 48;
    bool ok = EVP_PKEY_derive(pctx, out, &outlen) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool hkdf_sha384_evp_kdf(std::string secret, unsigned char out[48])
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    char md_name[] = "SHA-384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret.data(), secret.size()),
        OSSL_PARAM_construct_end(),
    };
    bool ok = EVP_KDF_derive(kctx, out, 48, params) == 1;
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ok;
}

bool tls12_prf_sha384(const std::string &secret, const std::string &seed, unsigned char out[48])
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_TLS1_PRF, nullptr);
    EVP_PKEY_derive_init(pctx);
    EVP_PKEY_CTX_set_tls1_prf_md(pctx, EVP_sha384());
    EVP_PKEY_CTX_set1_tls1_prf_secret(pctx, reinterpret_cast<const unsigned char *>(secret.data()),
                                      static_cast<int>(secret.size()));
    EVP_PKEY_CTX_add1_tls1_prf_seed(pctx, reinterpret_cast<const unsigned char *>(seed.data()),
                                    static_cast<int>(seed.size()));
    size_t outlen = 48;
    bool ok = EVP_PKEY_derive(pctx, out, &outlen) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool pbkdf2_hmac_sha384(const std::string &password, const std::string &salt, unsigned char out[48])
{
    return PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                             reinterpret_cast<const unsigned char *>(salt.data()), static_cast<int>(salt.size()),
                             210000, EVP_sha384(), 48, out) == 1;
}

X509_ALGOR *pbes2_prf_hmac_sha384(unsigned char salt[16])
{
    return PKCS5_pbe2_set_iv(EVP_aes_256_cbc(), 600000, salt, 16, nullptr, NID_hmacWithSHA384);
}
