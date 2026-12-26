// SHA3-384 inside HMAC and key derivation. Every other LIM language counts these as SHA3-384 (Go hmac.New(sha3.New384)
// and hkdf.*(sha3.New384 | crypto.SHA3_384.New); Python hmac.new/pbkdf2_hmac with "sha3_384"; Rust Hmac<Sha3_384>;
// .NET HMACSHA3_384 with CryptoFunction=mac). In OpenSSL the digest is either the EVP_sha3_384() getter (already caught
// by the getter rule) or a string passed as a MAC/KDF *parameter* (OSSL_MAC_PARAM_DIGEST / OSSL_KDF_PARAM_DIGEST =
// "digest") or as the digest-name argument (arg 3) of EVP_Q_mac. All forms below were run against libcrypto 3.5.2 and
// agree (HMAC() == EVP_Q_mac "SHA3-384" == EVP_Q_mac "sha3-384"; HKDF and PBKDF2 derive).
//
// Expected EncryptionAlgorithm usages:
//   SHA3-384 | hmac_sha3_384_oneshot         | EVP_sha3_384 (argument of HMAC)               | CryptoFunction=mac
//   SHA3-384 | hmac_sha3_384_legacy_ctx      | EVP_sha3_384 (argument of HMAC_Init_ex)       | CryptoFunction=mac
//   SHA3-384 | hmac_sha3_384_evp_mac         | OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA3-384", 0) | CryptoFunction=mac
//   SHA3-384 | hmac_sha3_384_quick           | EVP_Q_mac(..., "HMAC", nullptr, "sha3-384", ...) | CryptoFunction=mac
//   SHA3-384 | hmac_sha3_384_pkey            | EVP_sha3_384 (argument of EVP_DigestSignInit with an HMAC key) | CryptoFunction=mac (or digest; see RESEARCH.md)
//   SHA3-384 | hkdf_sha3_384_pkey_ctx        | EVP_sha3_384 (argument of EVP_PKEY_CTX_set_hkdf_md) | CryptoFunction unset (KDF)
//   SHA3-384 | hkdf_sha3_384_evp_kdf         | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA3-384", 0) | CryptoFunction unset (KDF)
//   SHA3-384 | pbkdf2_hmac_sha3_384          | EVP_sha3_384 (argument of PKCS5_PBKDF2_HMAC)  | CryptoFunction unset (KDF)
//   SHA3-384 | pbkdf2_sha3_384_evp_kdf       | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, kDigest, 0), kDigest = OSSL_DIGEST_NAME_SHA3_384 | CryptoFunction unset (KDF)
// Expected NOT detected:
//   EVP_MAC_fetch(..., "HMAC", ...)     | the MAC is HMAC; the hash is only in the "digest" param
//   EVP_KDF_fetch(..., "HKDF", ...)     | same, hash is in the param
//   EVP_KDF_fetch(..., "PBKDF2", ...)   | same

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <memory>
#include <string>
#include <vector>

std::vector<unsigned char> hmac_sha3_384_oneshot(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha3_384(), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(msg.data()),
         msg.size(), out.data(), &len);
    out.resize(len);
    return out;
}

void hmac_sha3_384_legacy_ctx(const std::string &key, const std::string &msg, unsigned char out[48])
{
    HMAC_CTX *ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key.data(), static_cast<int>(key.size()), EVP_sha3_384(), nullptr);
    HMAC_Update(ctx, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    unsigned int len = 0;
    HMAC_Final(ctx, out, &len);
    HMAC_CTX_free(ctx);
}

std::vector<unsigned char> hmac_sha3_384_evp_mac(const std::string &key, const std::string &msg)
{
    struct MacDeleter
    {
        void operator()(EVP_MAC *m) const { EVP_MAC_free(m); }
    };
    std::unique_ptr<EVP_MAC, MacDeleter> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac.get());
    char digest[] = "SHA3-384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_MAC_init(ctx, reinterpret_cast<const unsigned char *>(key.data()), key.size(), params);
    EVP_MAC_update(ctx, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    EVP_MAC_final(ctx, out.data(), &len, out.size());
    out.resize(len);
    EVP_MAC_CTX_free(ctx);
    return out;
}

std::vector<unsigned char> hmac_sha3_384_quick(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    EVP_Q_mac(nullptr, "HMAC", nullptr, "sha3-384", nullptr, key.data(), key.size(),
              reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out.data(), out.size(), &len);
    out.resize(len);
    return out;
}

std::vector<unsigned char> hmac_sha3_384_pkey(const std::string &key, const std::string &msg)
{
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, nullptr,
                                                  reinterpret_cast<const unsigned char *>(key.data()), key.size());
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(ctx, nullptr, EVP_sha3_384(), nullptr, pkey);
    EVP_DigestSignUpdate(ctx, msg.data(), msg.size());
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = out.size();
    EVP_DigestSignFinal(ctx, out.data(), &len);
    out.resize(len);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return out;
}

std::vector<unsigned char> hkdf_sha3_384_pkey_ctx(const std::string &ikm, const std::string &salt,
                                                  const std::string &info)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha3_384());
    EVP_PKEY_CTX_set1_hkdf_salt(ctx, reinterpret_cast<const unsigned char *>(salt.data()), static_cast<int>(salt.size()));
    EVP_PKEY_CTX_set1_hkdf_key(ctx, reinterpret_cast<const unsigned char *>(ikm.data()), static_cast<int>(ikm.size()));
    EVP_PKEY_CTX_add1_hkdf_info(ctx, reinterpret_cast<const unsigned char *>(info.data()), static_cast<int>(info.size()));
    std::vector<unsigned char> out(48);
    size_t len = out.size();
    EVP_PKEY_derive(ctx, out.data(), &len);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

std::vector<unsigned char> hkdf_sha3_384_evp_kdf(std::string ikm, std::string salt)
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    char digest[] = "SHA3-384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm.data(), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(48);
    EVP_KDF_derive(ctx, out.data(), out.size(), params);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return out;
}

std::vector<unsigned char> pbkdf2_hmac_sha3_384(const std::string &password, const std::string &salt)
{
    std::vector<unsigned char> out(48);
    PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                      reinterpret_cast<const unsigned char *>(salt.data()), static_cast<int>(salt.size()), 600000,
                      EVP_sha3_384(), static_cast<int>(out.size()), out.data());
    return out;
}

std::vector<unsigned char> pbkdf2_sha3_384_evp_kdf(std::string password, std::string salt)
{
    static char kDigest[] = OSSL_DIGEST_NAME_SHA3_384;
    unsigned int iterations = 600000;
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "PBKDF2", nullptr);
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, kDigest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password.data(), password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(48);
    EVP_KDF_derive(ctx, out.data(), out.size(), params);
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return out;
}
