// Mbed TLS / PSA false-positive traps for SHA-256.
//
// Expected EncryptionAlgorithm usages:
//   SHA-224     | sha224_via_sha256_oneshot  | mbedtls_sha256(input, ilen, output, 1)          | -
//   SHA-224     | sha224_via_sha256_starts   | mbedtls_sha256_starts(&ctx, 1)                  | -
//   SHA-224     | sha224_md                  | mbedtls_md_info_from_type(MBEDTLS_MD_SHA224)    | -
//   SHA3-256    | sha3_256_md                | mbedtls_md_info_from_type(MBEDTLS_MD_SHA3_256)  | -
//   SHA-512/256 | psa_sha512_256             | psa_hash_compute(PSA_ALG_SHA_512_256, ...)      | -
//   SHA3-256    | psa_sha3_256               | psa_hash_compute(PSA_ALG_SHA3_256, ...)         | -
// Expected NOT detected (as SHA-256):
//   mbedtls_sha256(..., 1) / mbedtls_sha256_starts(&ctx, 1) | is224 = 1 selects SHA-224 (same function name)
//   MBEDTLS_MD_SHA224 / MBEDTLS_MD_SHA3_256                 | other algorithms
//   PSA_ALG_SHA_512_256 / PSA_ALG_SHA3_256                  | SHA-512/256 and SHA3-256
//   mbedtls_md_info_from_string("SHA-256") / ("sha256")     | rejected by mbedtls (strcmp against "SHA256"), returns NULL
//   mbedtls_md_get_type(info) == MBEDTLS_MD_SHA256          | comparison, not a use
//   mbedtls_sha256_self_test                                | library self test
//   #if defined(MBEDTLS_SHA256_C)                           | build-configuration macro
//   MBEDTLS_TLS1_3_AES_128_GCM_SHA256 in a ciphersuite list | TLS configuration, not a hash call
//   PSA_HASH_LENGTH(PSA_ALG_SHA_256)                        | size macro (optional: only if PSA_ALG_SHA_256 is matched by argument position)

#include <mbedtls/md.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

#include <algorithm>
#include <array>
#include <string>

std::array<unsigned char, 28> sha224_via_sha256_oneshot(const std::string &data)
{
    std::array<unsigned char, 28> out{};
    std::array<unsigned char, 32> full{};
    mbedtls_sha256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), full.data(), 1);
    std::copy(full.begin(), full.begin() + 28, out.begin());
    return out;
}

void sha224_via_sha256_starts(mbedtls_sha256_context *ctx)
{
    mbedtls_sha256_starts(ctx, 1);
}

const mbedtls_md_info_t *sha224_md() { return mbedtls_md_info_from_type(MBEDTLS_MD_SHA224); }

const mbedtls_md_info_t *sha3_256_md() { return mbedtls_md_info_from_type(MBEDTLS_MD_SHA3_256); }

const mbedtls_md_info_t *rejected_dashed_name() { return mbedtls_md_info_from_string("SHA-256"); }

const mbedtls_md_info_t *rejected_lowercase_name() { return mbedtls_md_info_from_string("sha256"); }

bool is_sha256(const mbedtls_md_info_t *info) { return mbedtls_md_get_type(info) == MBEDTLS_MD_SHA256; }

int run_self_test() { return mbedtls_sha256_self_test(0); }

bool sha256_compiled_in()
{
#if defined(MBEDTLS_SHA256_C)
    return true;
#else
    return false;
#endif
}

const int *allowed_suites()
{
    static const int suites[] = {MBEDTLS_TLS1_3_AES_128_GCM_SHA256, 0};
    return suites;
}

psa_status_t psa_sha512_256(const uint8_t *in, size_t n, uint8_t *out, size_t out_size, size_t *len)
{
    return psa_hash_compute(PSA_ALG_SHA_512_256, in, n, out, out_size, len);
}

psa_status_t psa_sha3_256(const uint8_t *in, size_t n, uint8_t *out, size_t out_size, size_t *len)
{
    return psa_hash_compute(PSA_ALG_SHA3_256, in, n, out, out_size, len);
}

constexpr size_t kSha256Length = PSA_HASH_LENGTH(PSA_ALG_SHA_256);

size_t sha256_length() { return kSha256Length; }
