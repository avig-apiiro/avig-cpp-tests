// Mbed TLS 3.x (3.6 LTS) legacy crypto API. SHA-384 has NO function of its own: it is the SHA-512 module run with
// the runtime flag `is384` = 1 - mbedtls_sha512_starts(ctx, 1) and the one-shot mbedtls_sha512(in, len, out, 1).
// is384 = 0 means SHA-512. So the algorithm lives in an int ARGUMENT (last argument of both calls), and
// mbedtls_sha512_context / mbedtls_sha512_update / mbedtls_sha512_finish say nothing on their own.
// The generic message-digest layer (mbedtls/md.h) names it by the enum MBEDTLS_MD_SHA384 (0x0a) or by the exact,
// case-sensitive string "SHA384" for mbedtls_md_info_from_string ("SHA-384" / "sha384" return NULL).
// HMAC = mbedtls_md_setup(ctx, info, 1) or mbedtls_md_hmac(info, ...); HKDF = mbedtls_hkdf(info, ...);
// PBKDF2 = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA384, ...).
// Mbed TLS 4.0 / TF-PSA-Crypto 1.x: sha512.h moved to the private header mbedtls/private/sha512.h; md.h stays public.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_oneshot               | mbedtls_sha512(in, len, out, 1)                  | CryptoFunction=digest
//   SHA-384 | sha384_streaming             | mbedtls_sha512_starts(&ctx, 1)                   | CryptoFunction=digest
//   SHA-384 | sha384_streaming_named_flag  | mbedtls_sha512_starts(&ctx, kIs384) with constexpr int kIs384 = 1 | CryptoFunction=digest (needs constant propagation; stretch)
//   SHA-384 | sha384_md_by_type            | mbedtls_md_info_from_type(MBEDTLS_MD_SHA384)     | CryptoFunction=digest
//   SHA-384 | sha384_md_by_name           | mbedtls_md_info_from_string("SHA384")            | CryptoFunction=digest
//   SHA-384 | hmac_sha384_ctx              | MBEDTLS_MD_SHA384 + mbedtls_md_setup(..., 1)     | CryptoFunction=mac
//   SHA-384 | hmac_sha384_oneshot          | MBEDTLS_MD_SHA384 (info passed to mbedtls_md_hmac) | CryptoFunction=mac
//   SHA-384 | hkdf_sha384                  | MBEDTLS_MD_SHA384 (info passed to mbedtls_hkdf)  | CryptoFunction unset (KDF)
//   SHA-384 | pbkdf2_hmac_sha384           | mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA384, ...) | CryptoFunction unset (KDF)
//   SHA-384 | ecdsa_sign_sha384            | mbedtls_pk_sign(ctx, MBEDTLS_MD_SHA384, ...)     | CryptoFunction=digest (EC/RSA label comes from the key)
// Expected NOT detected:
//   mbedtls_sha512_init / _update / _finish / _free | shared with SHA-512; only starts/one-shot's is384 decides
//   mbedtls_md / mbedtls_md_starts / mbedtls_md_update / mbedtls_md_finish | generic plumbing; the md_info decides

#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/sha512.h>

#include <array>
#include <string>
#include <vector>

namespace {
constexpr int kIs384 = 1;
}

std::array<unsigned char, 64> sha384_oneshot(const std::string &data)
{
    std::array<unsigned char, 64> out{};
    mbedtls_sha512(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data(), 1);
    return out;
}

std::array<unsigned char, 64> sha384_streaming(const std::vector<std::string> &chunks)
{
    mbedtls_sha512_context ctx;
    mbedtls_sha512_init(&ctx);
    mbedtls_sha512_starts(&ctx, 1);
    for (const auto &chunk : chunks) {
        mbedtls_sha512_update(&ctx, reinterpret_cast<const unsigned char *>(chunk.data()), chunk.size());
    }
    std::array<unsigned char, 64> out{};
    mbedtls_sha512_finish(&ctx, out.data());
    mbedtls_sha512_free(&ctx);
    return out;
}

std::array<unsigned char, 64> sha384_streaming_named_flag(const std::string &data)
{
    mbedtls_sha512_context ctx;
    mbedtls_sha512_init(&ctx);
    mbedtls_sha512_starts(&ctx, kIs384);
    mbedtls_sha512_update(&ctx, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    std::array<unsigned char, 64> out{};
    mbedtls_sha512_finish(&ctx, out.data());
    mbedtls_sha512_free(&ctx);
    return out;
}

std::vector<unsigned char> sha384_md_by_type(const std::string &data)
{
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA384);
    std::vector<unsigned char> out(mbedtls_md_get_size(info));
    mbedtls_md(info, reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data());
    return out;
}

const mbedtls_md_info_t *sha384_md_by_name()
{
    return mbedtls_md_info_from_string("SHA384");
}

std::vector<unsigned char> hmac_sha384_ctx(const std::string &key, const std::string &msg)
{
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA384), 1);
    mbedtls_md_hmac_starts(&ctx, reinterpret_cast<const unsigned char *>(key.data()), key.size());
    mbedtls_md_hmac_update(&ctx, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    std::vector<unsigned char> out(48);
    mbedtls_md_hmac_finish(&ctx, out.data());
    mbedtls_md_free(&ctx);
    return out;
}

std::vector<unsigned char> hmac_sha384_oneshot(const std::string &key, const std::string &msg)
{
    std::vector<unsigned char> out(48);
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA384), reinterpret_cast<const unsigned char *>(key.data()),
                    key.size(), reinterpret_cast<const unsigned char *>(msg.data()), msg.size(), out.data());
    return out;
}

std::vector<unsigned char> hkdf_sha384(const std::string &secret, const std::string &salt, const std::string &info)
{
    std::vector<unsigned char> okm(48);
    mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA384), reinterpret_cast<const unsigned char *>(salt.data()),
                 salt.size(), reinterpret_cast<const unsigned char *>(secret.data()), secret.size(),
                 reinterpret_cast<const unsigned char *>(info.data()), info.size(), okm.data(), okm.size());
    return okm;
}

std::vector<unsigned char> pbkdf2_hmac_sha384(const std::string &password, const std::string &salt)
{
    std::vector<unsigned char> key(32);
    mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA384, reinterpret_cast<const unsigned char *>(password.data()),
                                  password.size(), reinterpret_cast<const unsigned char *>(salt.data()), salt.size(),
                                  210000, static_cast<unsigned int>(key.size()), key.data());
    return key;
}

int ecdsa_sign_sha384(mbedtls_pk_context *key, const unsigned char hash[48], std::vector<unsigned char> &sig,
                      mbedtls_f_rng_t *rng, void *rng_state)
{
    sig.resize(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    int rc = mbedtls_pk_sign(key, MBEDTLS_MD_SHA384, hash, 48, sig.data(), sig.size(), &sig_len, rng, rng_state);
    sig.resize(sig_len);
    return rc;
}
