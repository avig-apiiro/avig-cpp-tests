// Mbed TLS 3.6 LTS legacy API. Two ways to name SHA-256:
//  1. mbedtls/sha256.h functions mbedtls_sha256_* - BUT the same functions do SHA-224 when the trailing `is224` argument
//     is non-zero: mbedtls_sha256_starts(ctx, is224) and mbedtls_sha256(input, ilen, output, is224). SHA-256 only when
//     that argument is 0 / false.
//  2. The generic message-digest layer (mbedtls/md.h): enum MBEDTLS_MD_SHA256 passed to mbedtls_md_info_from_type,
//     mbedtls_pkcs5_pbkdf2_hmac_ext, mbedtls_pk_sign/verify, mbedtls_rsa_set_padding, mbedtls_ecdsa_write_signature..., or
//     the exact string "SHA256" (strcmp, case-sensitive; "SHA-256" and "sha256" return NULL) to
//     mbedtls_md_info_from_string. The md_info pointer then flows into mbedtls_md, mbedtls_md_hmac, mbedtls_md_setup,
//     mbedtls_hkdf, mbedtls_hmac_drbg_seed.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_oneshot                | mbedtls_sha256(input, ilen, output, 0)       | CryptoFunction=digest
//   SHA-256 | sha256_incremental            | mbedtls_sha256_starts(&ctx, 0) (+ init/update/finish/free) | CryptoFunction=digest
//   SHA-256 | Sha256Stream (ctor)           | mbedtls_sha256_starts(&ctx_, /* is224 = */ false) | CryptoFunction=digest
//   SHA-256 | md_sha256_by_type             | mbedtls_md_info_from_type(MBEDTLS_MD_SHA256)  | CryptoFunction=digest
//   SHA-256 | md_sha256_by_name             | mbedtls_md_info_from_string("SHA256")         | CryptoFunction=digest
//   SHA-256 | hmac_sha256_oneshot           | MBEDTLS_MD_SHA256 (md_info for mbedtls_md_hmac) | CryptoFunction=mac
//   SHA-256 | hmac_sha256_streaming         | MBEDTLS_MD_SHA256 (md_info for mbedtls_md_setup(..., 1)) | CryptoFunction=mac
//   SHA-256 | hkdf_sha256                   | MBEDTLS_MD_SHA256 (md_info for mbedtls_hkdf)  | CryptoFunction unset (KDF)
//   SHA-256 | pbkdf2_hmac_sha256            | mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, ...) | CryptoFunction unset (KDF)
//   SHA-256 | pk_sign_sha256                | mbedtls_pk_sign(..., MBEDTLS_MD_SHA256, ...)  | CryptoFunction=digest
//   SHA-256 | rsa_pss_sha256_padding        | mbedtls_rsa_set_padding(..., MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256) | CryptoFunction=digest
//   SHA-256 | ecdsa_sign_sha256             | mbedtls_ecdsa_write_signature(..., MBEDTLS_MD_SHA256, ...) | CryptoFunction=digest
//   SHA-256 | sha256_via_constant (kDigestType) | constexpr mbedtls_md_type_t kDigestType = MBEDTLS_MD_SHA256 (used in sha256_via_constant) | CryptoFunction=digest
// Expected NOT detected:
//   mbedtls_sha256_init / _update / _finish / _free / _clone (alone) | shared by SHA-224; starts()/one-shot decide
//   mbedtls_md / mbedtls_md_hmac / mbedtls_md_setup / mbedtls_hkdf  | generic; the md_info argument decides
//   mbedtls_pk_sign / mbedtls_rsa_set_padding itself                 | RSA/EC plumbing
//   MBEDTLS_RSA_PKCS_V21                                             | padding mode

#include <mbedtls/ecdsa.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha256.h>

#include <array>
#include <string>
#include <vector>

using Digest = std::array<unsigned char, 32>;

Digest sha256_oneshot(const std::string &data)
{
    Digest out{};
    mbedtls_sha256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data(), 0);
    return out;
}

Digest sha256_incremental(const std::vector<std::string> &chunks)
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    for (const auto &chunk : chunks) {
        mbedtls_sha256_update(&ctx, reinterpret_cast<const unsigned char *>(chunk.data()), chunk.size());
    }
    Digest out{};
    mbedtls_sha256_finish(&ctx, out.data());
    mbedtls_sha256_free(&ctx);
    return out;
}

class Sha256Stream
{
public:
    Sha256Stream()
    {
        mbedtls_sha256_init(&ctx_);
        mbedtls_sha256_starts(&ctx_, /* is224 = */ false);
    }
    ~Sha256Stream() { mbedtls_sha256_free(&ctx_); }

    void update(const unsigned char *data, size_t len) { mbedtls_sha256_update(&ctx_, data, len); }

    Digest finish()
    {
        Digest out{};
        mbedtls_sha256_finish(&ctx_, out.data());
        return out;
    }

private:
    mbedtls_sha256_context ctx_{};
};

Digest md_sha256_by_type(const std::string &data)
{
    Digest out{};
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md(info, reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data());
    return out;
}

Digest md_sha256_by_name(const std::string &data)
{
    Digest out{};
    const mbedtls_md_info_t *info = mbedtls_md_info_from_string("SHA256");
    mbedtls_md(info, reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data());
    return out;
}

Digest hmac_sha256_oneshot(const std::string &key, const std::string &msg)
{
    Digest out{};
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), reinterpret_cast<const unsigned char *>(key.data()),
                    key.size(), reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out.data());
    return out;
}

Digest hmac_sha256_streaming(const std::string &key, const std::vector<std::string> &parts)
{
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    mbedtls_md_hmac_starts(&ctx, reinterpret_cast<const unsigned char *>(key.data()), key.size());
    for (const auto &part : parts) {
        mbedtls_md_hmac_update(&ctx, reinterpret_cast<const unsigned char *>(part.data()), part.size());
    }
    Digest out{};
    mbedtls_md_hmac_finish(&ctx, out.data());
    mbedtls_md_free(&ctx);
    return out;
}

std::vector<unsigned char> hkdf_sha256(const std::vector<unsigned char> &ikm, const std::vector<unsigned char> &salt,
                                       const std::string &info)
{
    std::vector<unsigned char> okm(32);
    mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), salt.data(), salt.size(), ikm.data(), ikm.size(),
                 reinterpret_cast<const unsigned char *>(info.data()), info.size(), okm.data(), okm.size());
    return okm;
}

std::vector<unsigned char> pbkdf2_hmac_sha256(const std::string &password, const std::vector<unsigned char> &salt)
{
    std::vector<unsigned char> key(32);
    mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, reinterpret_cast<const unsigned char *>(password.data()),
                                  password.size(), salt.data(), salt.size(), 600000,
                                  static_cast<uint32_t>(key.size()), key.data());
    return key;
}

std::vector<unsigned char> pk_sign_sha256(mbedtls_pk_context *pk, const Digest &hash, mbedtls_f_rng_t *rng,
                                          void *rng_ctx)
{
    std::vector<unsigned char> sig(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
    size_t len = 0;
    mbedtls_pk_sign(pk, MBEDTLS_MD_SHA256, hash.data(), hash.size(), sig.data(), sig.size(), &len, rng, rng_ctx);
    sig.resize(len);
    return sig;
}

void rsa_pss_sha256_padding(mbedtls_rsa_context *rsa)
{
    mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
}

std::vector<unsigned char> ecdsa_sign_sha256(mbedtls_ecdsa_context *ecdsa, const Digest &hash, mbedtls_f_rng_t *rng,
                                             void *rng_ctx)
{
    std::vector<unsigned char> sig(MBEDTLS_ECDSA_MAX_LEN);
    size_t len = 0;
    mbedtls_ecdsa_write_signature(ecdsa, MBEDTLS_MD_SHA256, hash.data(), hash.size(), sig.data(), sig.size(), &len,
                                  rng, rng_ctx);
    sig.resize(len);
    return sig;
}

constexpr mbedtls_md_type_t kDigestType = MBEDTLS_MD_SHA256;

Digest sha256_via_constant(const std::string &data)
{
    Digest out{};
    mbedtls_md(mbedtls_md_info_from_type(kDigestType), reinterpret_cast<const unsigned char *>(data.data()),
               data.size(), out.data());
    return out;
}
