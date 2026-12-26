// MD5 inside HMAC and key derivation. Every other LIM language counts these as MD5 (Go hmac.New(md5.New) and
// hkdf.*(md5.New); Node createHmac/pbkdf2/hkdf("md5"); Python hmac.new/pbkdf2_hmac with md5; Rust Hmac<Md5>;
// .NET HMACMD5 with CryptoFunction=mac). In OpenSSL the digest is either the EVP_md5() getter (already caught by the
// getter rule) or the string "MD5" passed as a MAC/KDF *parameter* (OSSL_MAC_PARAM_DIGEST / OSSL_KDF_PARAM_DIGEST =
// "digest") or as the digest-name argument of EVP_Q_mac.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | hmac_md5_oneshot              | EVP_md5 (argument of HMAC)                  | CryptoFunction=mac
//   MD5 | hmac_md5_legacy_ctx           | EVP_md5 (argument of HMAC_Init_ex)          | CryptoFunction=mac
//   MD5 | hmac_md5_evp_mac              | OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "MD5", 0) | CryptoFunction=mac
//   MD5 | hmac_md5_quick                | EVP_Q_mac(..., "HMAC", nullptr, "md5", ...) | CryptoFunction=mac
//   MD5 | hmac_md5_pkey                 | EVP_md5 (argument of EVP_DigestSignInit with an HMAC key) | CryptoFunction=mac
//   MD5 | hkdf_md5_pkey_ctx             | EVP_md5 (argument of EVP_PKEY_CTX_set_hkdf_md) | CryptoFunction unset (KDF)
//   MD5 | hkdf_md5_evp_kdf              | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "MD5", 0) | CryptoFunction unset (KDF)
//   MD5 | pbkdf2_hmac_md5               | EVP_md5 (argument of PKCS5_PBKDF2_HMAC)     | CryptoFunction unset (KDF)
//   MD5 | bytes_to_key_md5              | EVP_md5 (argument of EVP_BytesToKey)        | CryptoFunction unset (KDF; the classic `openssl enc` KDF)
// Expected NOT detected:
//   EVP_aes_256_cbc in bytes_to_key_md5 | AES (label AES), not MD5
//   EVP_MAC_fetch(..., "HMAC", ...)     | the MAC is HMAC; the hash is only in the "digest" param
//   EVP_KDF_fetch(..., "HKDF", ...)     | same, hash is in the param
//   PKCS5_PBKDF2_HMAC_SHA1              | SHA-1, not MD5

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <memory>
#include <string>
#include <vector>

std::vector<unsigned char> hmac_md5_oneshot(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_md5(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(msg.data()),
         msg.size(), out.data(), &len);
    out.resize(len);
    return out;
}

void hmac_md5_legacy_ctx(const std::string &key, const std::string &msg, unsigned char out[16])
{
    HMAC_CTX *ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key.data(), static_cast<int>(key.size()), EVP_md5(), nullptr);
    HMAC_Update(ctx, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    unsigned int len = 0;
    HMAC_Final(ctx, out, &len);
    HMAC_CTX_free(ctx);
}

std::vector<unsigned char> hmac_md5_evp_mac(const std::string &key, const std::string &msg)
{
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), &EVP_MAC_free);
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), &EVP_MAC_CTX_free);
    char digest_name[] = "MD5";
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

bool hmac_md5_quick(const std::string &key, const std::string &msg, unsigned char out[16])
{
    size_t outlen = 0;
    return EVP_Q_mac(nullptr, "HMAC", nullptr, "md5", nullptr, key.data(), key.size(),
                     reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out, 16, &outlen) != nullptr;
}

bool hmac_md5_pkey(const std::string &key, const std::string &msg, std::vector<unsigned char> &out)
{
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, nullptr,
                                                  reinterpret_cast<const unsigned char *>(key.data()), key.size());
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(ctx, nullptr, EVP_md5(), nullptr, pkey);
    size_t len = 0;
    EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    out.resize(len);
    bool ok = EVP_DigestSign(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()),
                             msg.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

bool hkdf_md5_pkey_ctx(const std::string &secret, const std::string &salt, unsigned char out[32])
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    EVP_PKEY_derive_init(pctx);
    EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_md5());
    EVP_PKEY_CTX_set1_hkdf_key(pctx, reinterpret_cast<const unsigned char *>(secret.data()),
                               static_cast<int>(secret.size()));
    EVP_PKEY_CTX_set1_hkdf_salt(pctx, reinterpret_cast<const unsigned char *>(salt.data()),
                                static_cast<int>(salt.size()));
    size_t outlen = 32;
    bool ok = EVP_PKEY_derive(pctx, out, &outlen) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool hkdf_md5_evp_kdf(std::string secret, unsigned char out[32])
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    char md_name[] = "MD5";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, secret.data(), secret.size()),
        OSSL_PARAM_construct_end(),
    };
    bool ok = EVP_KDF_derive(kctx, out, 32, params) == 1;
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ok;
}

bool pbkdf2_hmac_md5(const std::string &password, const std::string &salt, unsigned char out[16])
{
    return PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                             reinterpret_cast<const unsigned char *>(salt.data()), static_cast<int>(salt.size()),
                             10000, EVP_md5(), 16, out) == 1;
}

bool bytes_to_key_md5(const std::string &password, const unsigned char salt[8], unsigned char key[32],
                      unsigned char iv[16])
{
    return EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), salt, reinterpret_cast<const unsigned char *>(password.data()),
                          static_cast<int>(password.size()), 1, key, iv) > 0;
}
