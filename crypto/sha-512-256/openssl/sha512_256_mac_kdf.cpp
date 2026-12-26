// SHA-512/256 inside HMAC and key derivation. Every other LIM language labels these SHA-512/256: Go hmac.New and
// hkdf.Key/Extract/Expand/New with sha512.New512_256 or crypto.SHA512_256.New; Node createHmac/pbkdf2/hkdf("sha512-256");
// Python hmac.new/pbkdf2_hmac with "sha512_256"; Rust Hmac<Sha512_256>; Java Mac "HmacSHA512/256" and SecretKeyFactory
// "PBKDF2WithHmacSHA512/256". In OpenSSL the digest is either the EVP_sha512_256() getter (caught by the getter rule)
// or the string passed as a MAC/KDF parameter (OSSL_MAC_PARAM_DIGEST / OSSL_KDF_PARAM_DIGEST = "digest") or as the
// digest-name argument (arg 3) of EVP_Q_mac. Verified against libcrypto 3.5.2: HMAC(EVP_sha512_256()) and
// EVP_Q_mac(.., "sha512-256", ..) agree, and both DIFFER from HMAC-SHA-512 truncated to 32 bytes (libsodium's
// crypto_auth_hmacsha512256 - see ../libsodium/not_sha512_256.cpp).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | hmac_sha512_256_oneshot     | EVP_sha512_256 (argument of HMAC)                 | CryptoFunction=mac
//   SHA-512/256 | hmac_sha512_256_legacy_ctx  | EVP_sha512_256 (argument of HMAC_Init_ex)         | CryptoFunction=mac
//   SHA-512/256 | hmac_sha512_256_evp_mac     | OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA2-512/256", 0) | CryptoFunction=mac
//   SHA-512/256 | hmac_sha512_256_quick       | EVP_Q_mac(..., "HMAC", nullptr, "SHA512-256", ...) | CryptoFunction=mac
//   SHA-512/256 | hkdf_sha512_256_pkey_ctx    | EVP_sha512_256 (argument of EVP_PKEY_CTX_set_hkdf_md) | CryptoFunction unset (KDF)
//   SHA-512/256 | hkdf_sha512_256_evp_kdf     | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA-512/256", 0) | CryptoFunction unset (KDF)
//   SHA-512/256 | pbkdf2_hmac_sha512_256      | EVP_sha512_256 (argument of PKCS5_PBKDF2_HMAC)    | CryptoFunction unset (KDF)
//   SHA-512/256 | pbkdf2_sha512_256_evp_kdf   | OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "sha512-256", 0) | CryptoFunction unset (KDF)
//   SHA-512/256 | pbes2_prf_hmac_sha512_256   | NID_hmacWithSHA512_256 (prf_nid argument of PKCS5_pbe2_set_iv) | CryptoFunction unset (KDF; stretch, rare)
// Expected NOT detected:
//   EVP_aes_256_cbc in pbes2_prf_hmac_sha512_256 | AES (label AES)
//   EVP_MAC_fetch(..., "HMAC", ...) / EVP_KDF_fetch(..., "HKDF" | "PBKDF2", ...) | the hash is only in the "digest" param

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

std::vector<unsigned char> hmac_sha512_256_oneshot(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC(EVP_sha512_256(), key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<unsigned char> hmac_sha512_256_legacy_ctx(const std::string &key, const std::vector<std::string> &parts)
{
    std::unique_ptr<HMAC_CTX, decltype(&HMAC_CTX_free)> ctx(HMAC_CTX_new(), &HMAC_CTX_free);
    HMAC_Init_ex(ctx.get(), key.data(), static_cast<int>(key.size()), EVP_sha512_256(), nullptr);
    for (const auto &part : parts) {
        HMAC_Update(ctx.get(), reinterpret_cast<const unsigned char *>(part.data()), part.size());
    }
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    HMAC_Final(ctx.get(), out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<unsigned char> hmac_sha512_256_evp_mac(const std::string &key, const std::string &msg)
{
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), &EVP_MAC_free);
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac.get()), &EVP_MAC_CTX_free);
    char digest_name[] = "SHA2-512/256";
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

std::vector<unsigned char> hmac_sha512_256_quick(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA512-256", nullptr, key.data(), key.size(),
              reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out.data(), out.size(), &len);
    out.resize(len);
    return out;
}

std::vector<unsigned char> hkdf_sha512_256_pkey_ctx(const std::vector<unsigned char> &ikm,
                                                    const std::vector<unsigned char> &salt, const std::string &info)
{
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr),
                                                                     &EVP_PKEY_CTX_free);
    EVP_PKEY_derive_init(pctx.get());
    EVP_PKEY_CTX_set_hkdf_md(pctx.get(), EVP_sha512_256());
    EVP_PKEY_CTX_set1_hkdf_salt(pctx.get(), salt.data(), static_cast<int>(salt.size()));
    EVP_PKEY_CTX_set1_hkdf_key(pctx.get(), ikm.data(), static_cast<int>(ikm.size()));
    EVP_PKEY_CTX_add1_hkdf_info(pctx.get(), reinterpret_cast<const unsigned char *>(info.data()),
                                static_cast<int>(info.size()));
    std::vector<unsigned char> out(32);
    size_t len = out.size();
    EVP_PKEY_derive(pctx.get(), out.data(), &len);
    return out;
}

std::vector<unsigned char> hkdf_sha512_256_evp_kdf(std::vector<unsigned char> ikm, std::string info)
{
    std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), &EVP_KDF_free);
    std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(kdf.get()), &EVP_KDF_CTX_free);
    char digest_name[] = "SHA-512/256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm.data(), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info.data(), info.size()),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(32);
    EVP_KDF_derive(ctx.get(), out.data(), out.size(), params);
    return out;
}

std::vector<unsigned char> pbkdf2_hmac_sha512_256(const std::string &password, const std::vector<unsigned char> &salt)
{
    std::vector<unsigned char> out(32);
    PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), salt.data(), static_cast<int>(salt.size()),
                      600000, EVP_sha512_256(), static_cast<int>(out.size()), out.data());
    return out;
}

std::vector<unsigned char> pbkdf2_sha512_256_evp_kdf(std::string password, std::vector<unsigned char> salt)
{
    std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "PBKDF2", nullptr), &EVP_KDF_free);
    std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(kdf.get()), &EVP_KDF_CTX_free);
    char digest_name[] = "sha512-256";
    unsigned int iterations = 600000;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password.data(), password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt.data(), salt.size()),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iterations),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(32);
    EVP_KDF_derive(ctx.get(), out.data(), out.size(), params);
    return out;
}

X509_ALGOR *pbes2_prf_hmac_sha512_256(unsigned char *salt, int saltlen)
{
    return PKCS5_pbe2_set_iv(EVP_aes_256_cbc(), 600000, salt, saltlen, nullptr, NID_hmacWithSHA512_256);
}
