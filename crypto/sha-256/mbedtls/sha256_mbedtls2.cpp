// Mbed TLS 2.x (2.28 LTS, end of life but still common in vendored/embedded code, e.g. older ESP-IDF). The int-returning
// SHA-256 functions carry a _ret suffix; the unsuffixed names are MBEDTLS_DEPRECATED void functions (removed in 3.0,
// where the unsuffixed names became the int-returning ones). The trailing is224 argument applies to both generations.
// Compile-check against Mbed TLS 2.28 headers.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_ret_oneshot            | mbedtls_sha256_ret(input, ilen, output, 0)   | CryptoFunction=digest
//   SHA-256 | sha256_ret_incremental        | mbedtls_sha256_starts_ret(&ctx, 0) (+ update_ret / finish_ret) | CryptoFunction=digest
//   SHA-256 | sha256_deprecated_void        | mbedtls_sha256_starts(&ctx, 0) (2.x deprecated void API) | CryptoFunction=digest
//   SHA-256 | sha256_deprecated_oneshot     | mbedtls_sha256(input, ilen, output, 0) (2.x deprecated void API) | CryptoFunction=digest
// Expected NOT detected:
//   mbedtls_sha256_update_ret / finish_ret alone | shared by SHA-224

#define MBEDTLS_DEPRECATED_WARNING
#include <mbedtls/sha256.h>

#include <array>
#include <string>

using Digest = std::array<unsigned char, 32>;

Digest sha256_ret_oneshot(const std::string &data)
{
    Digest out{};
    mbedtls_sha256_ret(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data(), 0);
    return out;
}

Digest sha256_ret_incremental(const std::string &data)
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts_ret(&ctx, 0);
    mbedtls_sha256_update_ret(&ctx, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    Digest out{};
    mbedtls_sha256_finish_ret(&ctx, out.data());
    mbedtls_sha256_free(&ctx);
    return out;
}

Digest sha256_deprecated_void(const std::string &data)
{
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, reinterpret_cast<const unsigned char *>(data.data()), data.size());
    Digest out{};
    mbedtls_sha256_finish(&ctx, out.data());
    mbedtls_sha256_free(&ctx);
    return out;
}

Digest sha256_deprecated_oneshot(const std::string &data)
{
    Digest out{};
    mbedtls_sha256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data(), 0);
    return out;
}
