// Mbed TLS 2.28 LTS (end of life, still vendored widely). Same is384 runtime flag as 3.x, but the functions carry the
// `_ret` suffix: mbedtls_sha512_starts_ret(ctx, is384), mbedtls_sha512_ret(in, len, out, is384). The un-suffixed names
// still exist in 2.28 as MBEDTLS_DEPRECATED void-returning wrappers (unless MBEDTLS_DEPRECATED_REMOVED), and in 3.x
// the un-suffixed names are the int-returning current API - so both spellings must be matched, always on the is384
// argument. PBKDF2 in 2.28 takes an HMAC md context (mbedtls_pkcs5_pbkdf2_hmac), so the hash is named only where the
// context is set up with MBEDTLS_MD_SHA384.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_oneshot_ret           | mbedtls_sha512_ret(in, len, out, 1)               | CryptoFunction=digest
//   SHA-384 | sha384_streaming_ret         | mbedtls_sha512_starts_ret(&ctx, 1)                | CryptoFunction=digest
//   SHA-384 | sha384_deprecated_oneshot    | mbedtls_sha512(in, len, out, 1) (2.28 deprecated void form) | CryptoFunction=digest
//   SHA-384 | pbkdf2_hmac_sha384_legacy    | MBEDTLS_MD_SHA384 (+ mbedtls_md_setup(..., 1)) feeding mbedtls_pkcs5_pbkdf2_hmac | CryptoFunction unset (KDF)
// Expected NOT detected:
//   mbedtls_sha512_update_ret / mbedtls_sha512_finish_ret | shared with SHA-512
//   mbedtls_pkcs5_pbkdf2_hmac                             | the md context decides the hash

#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/sha512.h>

#include <array>
#include <string>
#include <vector>

std::array<unsigned char, 64> sha384_oneshot_ret(const std::string &data)
{
    std::array<unsigned char, 64> out{};
    mbedtls_sha512_ret(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data(), 1);
    return out;
}

std::array<unsigned char, 64> sha384_streaming_ret(const std::vector<std::string> &chunks)
{
    mbedtls_sha512_context ctx;
    mbedtls_sha512_init(&ctx);
    mbedtls_sha512_starts_ret(&ctx, 1);
    for (const auto &chunk : chunks) {
        mbedtls_sha512_update_ret(&ctx, reinterpret_cast<const unsigned char *>(chunk.data()), chunk.size());
    }
    std::array<unsigned char, 64> out{};
    mbedtls_sha512_finish_ret(&ctx, out.data());
    mbedtls_sha512_free(&ctx);
    return out;
}

std::array<unsigned char, 64> sha384_deprecated_oneshot(const std::string &data)
{
    std::array<unsigned char, 64> out{};
    mbedtls_sha512(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data(), 1);
    return out;
}

std::vector<unsigned char> pbkdf2_hmac_sha384_legacy(const std::string &password, const std::string &salt)
{
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA384), 1);
    std::vector<unsigned char> key(32);
    mbedtls_pkcs5_pbkdf2_hmac(&ctx, reinterpret_cast<const unsigned char *>(password.data()), password.size(),
                              reinterpret_cast<const unsigned char *>(salt.data()), salt.size(), 210000,
                              static_cast<uint32_t>(key.size()), key.data());
    mbedtls_md_free(&ctx);
    return key;
}
