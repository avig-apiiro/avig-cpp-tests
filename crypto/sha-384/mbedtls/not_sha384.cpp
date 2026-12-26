// False-positive traps for Mbed TLS SHA-384 detection (3.6 API).
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-384)
// Expected NOT detected:
//   mbedtls_sha512(in, len, out, 0) / mbedtls_sha512_starts(&ctx, 0) | SHA-512: same functions, is384 = 0
//   mbedtls_sha512_starts(&ctx, is384) with a runtime parameter       | unknown statically; do not guess either label
//   MBEDTLS_MD_SHA512                                                 | SHA-512
//   MBEDTLS_MD_SHA3_384 / mbedtls_md_info_from_string("SHA3-384")     | SHA3-384: contains "SHA" and "384"
//   PSA_ALG_SHA3_384 / PSA_ALG_SHA_512_224 / PSA_ALG_SHA_512_256      | SHA3-384, SHA-512/t
//   MBEDTLS_TLS1_3_AES_256_GCM_SHA384 / MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 | TLS cipher-suite ids (TLS CBOM)
//   MBEDTLS_ECP_DP_SECP384R1 / PSA_ECC_FAMILY_SECP_R1 with 384 bits   | the P-384 curve (EC label)
//   MBEDTLS_SHA384_C / MBEDTLS_MD_CAN_SHA384 in #if                   | build-configuration macros, not uses
//   MBEDTLS_MD_MAX_SIZE / PSA_HASH_MAX_SIZE                           | size constants

#include <mbedtls/ecp.h>
#include <mbedtls/md.h>
#include <mbedtls/sha512.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

#include <array>
#include <string>

std::array<unsigned char, 64> sha512_oneshot(const std::string &data)
{
    std::array<unsigned char, 64> out{};
    mbedtls_sha512(reinterpret_cast<const unsigned char *>(data.data()), data.size(), out.data(), 0);
    return out;
}

void sha512_streaming(mbedtls_sha512_context *ctx)
{
    mbedtls_sha512_starts(ctx, 0);
}

void sha2_64_runtime_choice(mbedtls_sha512_context *ctx, int is384)
{
    mbedtls_sha512_starts(ctx, is384);
}

const mbedtls_md_info_t *sha512_md()
{
    return mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
}

const mbedtls_md_info_t *sha3_384_md()
{
    return mbedtls_md_info_from_type(MBEDTLS_MD_SHA3_384);
}

const mbedtls_md_info_t *sha3_384_md_by_name()
{
    return mbedtls_md_info_from_string("SHA3-384");
}

psa_algorithm_t sha3_384_psa()
{
    return PSA_ALG_SHA3_384;
}

psa_algorithm_t sha512_224_psa()
{
    return PSA_ALG_SHA_512_224;
}

const int *tls_suites()
{
    static const int suites[] = {MBEDTLS_TLS1_3_AES_256_GCM_SHA384, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                                 0};
    return suites;
}

mbedtls_ecp_group_id p384_curve()
{
    return MBEDTLS_ECP_DP_SECP384R1;
}

bool sha384_compiled_in()
{
#if defined(MBEDTLS_MD_CAN_SHA384)
    return true;
#else
    return false;
#endif
}

size_t max_digest()
{
    return MBEDTLS_MD_MAX_SIZE;
}
