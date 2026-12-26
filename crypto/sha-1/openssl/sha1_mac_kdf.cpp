// SHA-1 inside HMAC and key derivation. Every other LIM language counts these as SHA-1 (Go hmac.New(sha1.New) and
// hkdf.*(sha1.New); Node createHmac/pbkdf2/hkdf("sha1"); Python hmac.new/pbkdf2_hmac with sha1; Rust Hmac<Sha1> and
// ring HMAC_SHA1_FOR_LEGACY_USE_ONLY; .NET HMACSHA1 with CryptoFunction=mac). In OpenSSL the digest is either the
// EVP_sha1() getter (already caught by the getter rule), the dedicated PKCS5_PBKDF2_HMAC_SHA1 function, or the string
// "SHA1" passed as a MAC/KDF *parameter* (OSSL_MAC_PARAM_DIGEST / OSSL_KDF_PARAM_DIGEST = "digest") or as the
// digest-name argument of EVP_Q_mac.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | hmac_sha1_oneshot             | EVP_sha1 (argument of HMAC)                    | CryptoFunction=mac
//   SHA-1 | totp_code                     | EVP_sha1 (argument of HMAC; RFC 6238 TOTP)     | CryptoFunction=mac
//   SHA-1 | hmac_sha1_legacy_ctx          | EVP_sha1 (argument of HMAC_Init_ex)            | CryptoFunction=mac
//   SHA-1 | hmac_sha1_evp_mac             | OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA1", 0) | CryptoFunction=mac
//   SHA-1 | hmac_sha1_quick               | EVP_Q_mac(..., "HMAC", nullptr, "sha1", ...)   | CryptoFunction=mac
//   SHA-1 | hmac_sha1_pkey                | EVP_sha1 (argument of EVP_DigestSignInit with an HMAC key) | CryptoFunction=mac
//   SHA-1 | pbkdf2_hmac_sha1_named        | PKCS5_PBKDF2_HMAC_SHA1                         | CryptoFunction unset (KDF)
//   SHA-1 | pbkdf2_hmac_sha1              | EVP_sha1 (argument of PKCS5_PBKDF2_HMAC)       | CryptoFunction unset (KDF)
//   SHA-1 | pbkdf2_sha1_evp_kdf           | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA-1", 0) | CryptoFunction unset (KDF)
//   SHA-1 | hkdf_sha1_pkey_ctx            | EVP_sha1 (argument of EVP_PKEY_CTX_set_hkdf_md) | CryptoFunction unset (KDF)
//   SHA-1 | hkdf_sha1_evp_kdf             | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA1", 0) | CryptoFunction unset (KDF)
// Expected NOT detected:
//   EVP_MAC_fetch(..., "HMAC", ...)     | the MAC is HMAC; the hash is only in the "digest" param
//   EVP_KDF_fetch(..., "HKDF"/"PBKDF2", ...) | same, hash is in the param
//   EVP_PKEY_HMAC                       | key type, no hash named

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

std::vector<unsigned char> hmac_sha1_oneshot(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(msg.data()),
         msg.size(), out.data(), &len);
    out.resize(len);
    return out;
}

uint32_t totp_code(const std::vector<unsigned char> &secret, uint64_t counter)
{
    unsigned char msg[8];
    for (int i = 7; i >= 0; --i)
    {
        msg[i] = static_cast<unsigned char>(counter & 0xff);
        counter >>= 8;
    }
    unsigned char mac[20];
    unsigned int len = 0;
    HMAC(EVP_sha1(), secret.data(), static_cast<int>(secret.size()), msg, sizeof(msg), mac, &len);
    const int offset = mac[19] & 0x0f;
    const uint32_t bin = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) |
                         mac[offset + 3];
    return bin % 1000000;
}

void hmac_sha1_legacy_ctx(const std::string &key, const std::string &msg, unsigned char out[20])
{
    HMAC_CTX *ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key.data(), static_cast<int>(key.size()), EVP_sha1(), nullptr);
    HMAC_Update(ctx, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    unsigned int len = 0;
    HMAC_Final(ctx, out, &len);
    HMAC_CTX_free(ctx);
}

std::vector<unsigned char> hmac_sha1_evp_mac(const std::string &key, const std::string &msg)
{
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), &EVP_MAC_free);
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), &EVP_MAC_CTX_free);
    char digest_name[] = "SHA1";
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

bool hmac_sha1_quick(const std::string &key, const std::string &msg, unsigned char out[20])
{
    size_t outlen = 0;
    return EVP_Q_mac(nullptr, "HMAC", nullptr, "sha1", nullptr, key.data(), key.size(),
                     reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out, 20, &outlen) != nullptr;
}

bool hmac_sha1_pkey(const std::string &key, const std::string &msg, std::vector<unsigned char> &out)
{
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, nullptr,
                                                  reinterpret_cast<const unsigned char *>(key.data()), key.size());
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(ctx, nullptr, EVP_sha1(), nullptr, pkey);
    size_t len = 0;
    EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    out.resize(len);
    bool ok = EVP_DigestSign(ctx, out.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()),
                             msg.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

bool pbkdf2_hmac_sha1_named(const std::string &password, const std::string &salt, unsigned char out[32])
{
    return PKCS5_PBKDF2_HMAC_SHA1(password.data(), static_cast<int>(password.size()),
                                  reinterpret_cast<const unsigned char *>(salt.data()), static_cast<int>(salt.size()),
                                  4096, 32, out) == 1;
}

bool pbkdf2_hmac_sha1(const std::string &password, const std::string &salt, unsigned char out[20])
{
    return PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                             reinterpret_cast<const unsigned char *>(salt.data()), static_cast<int>(salt.size()),
                             10000, EVP_sha1(), 20, out) == 1;
}

bool pbkdf2_sha1_evp_kdf(std::string password, std::string salt, unsigned char out[32])
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "PBKDF2", nullptr);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    char md_name[] = "SHA-1";
    unsigned int iterations = 10000;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, md_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password.data(), password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_end(),
    };
    bool ok = EVP_KDF_derive(kctx, out, 32, params) == 1;
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    return ok;
}

bool hkdf_sha1_pkey_ctx(const std::string &secret, const std::string &salt, unsigned char out[32])
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    EVP_PKEY_derive_init(pctx);
    EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha1());
    EVP_PKEY_CTX_set1_hkdf_key(pctx, reinterpret_cast<const unsigned char *>(secret.data()),
                               static_cast<int>(secret.size()));
    EVP_PKEY_CTX_set1_hkdf_salt(pctx, reinterpret_cast<const unsigned char *>(salt.data()),
                                static_cast<int>(salt.size()));
    size_t outlen = 32;
    bool ok = EVP_PKEY_derive(pctx, out, &outlen) == 1;
    EVP_PKEY_CTX_free(pctx);
    return ok;
}

bool hkdf_sha1_evp_kdf(std::string secret, unsigned char out[32])
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    char md_name[] = "SHA1";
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
