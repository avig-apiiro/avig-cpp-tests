// wolfSSL 5.9.x native API: hybrid ML-KEM groups by enum constant (WOLFSSL_* in wolfssl/ssl.h) or by name string.
// Requires a build with --enable-mlkem (WOLFSSL_HAVE_MLKEM); the IETF hybrids need WOLFSSL_PQC_HYBRIDS, the extra
// OQS-codepoint hybrids WOLFSSL_EXTRA_PQC_HYBRIDS, the Kyber round-3 ones WOLFSSL_MLKEM_KYBER.
// Name strings are matched case-INSENSITIVELY (XSTRNCASECMP in src/ssl.c). Note the X448 hybrid is spelled
// "MLKEM1024X448" / WOLFSSL_MLKEM1024X448 in wolfSSL, not "X448MLKEM1024".
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | key_share_x25519        | wolfSSL_UseKeyShare + constant WOLFSSL_X25519MLKEM768          | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ctx_groups_array        | wolfSSL_CTX_set_groups + constants WOLFSSL_SECP256R1MLKEM768, WOLFSSL_X25519MLKEM768 | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ssl_groups_cnsa         | wolfSSL_set_groups + constant WOLFSSL_SECP384R1MLKEM1024       | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | supported_curve_x448    | wolfSSL_CTX_UseSupportedCurve + constant WOLFSSL_MLKEM1024X448 | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | ctx_groups_list         | wolfSSL_CTX_set1_groups_list arg 2 "X25519MLKEM768:SecP256r1MLKEM768:X25519" | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ssl_curves_list         | wolfSSL_set1_curves_list arg 2 "secp384r1mlkem1024"            | ParameterSet=ML-KEM-1024 (lower case accepted)
//   Hybrid-ML-KEM | extra_hybrids           | wolfSSL_CTX_set_groups + constants WOLFSSL_X25519MLKEM512, WOLFSSL_X448MLKEM768, WOLFSSL_SECP521R1MLKEM1024 | ParameterSet=ML-KEM-512 (first match)
//   Hybrid-ML-KEM | legacy_kyber_hybrids    | wolfSSL_UseKeyShare + WOLFSSL_P256_KYBER_LEVEL1; wolfSSL_set1_groups_list "X25519_KYBER_LEVEL3" | ParameterSet=ML-KEM-512 / ML-KEM-768
//   Hybrid-ML-KEM | uptr_ctx                | wolfSSL_CTX_UseSupportedCurve on std::unique_ptr<WOLFSSL_CTX>, WOLFSSL_X25519MLKEM768 | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   WOLFSSL_ECC_X25519 / WOLFSSL_ECC_SECP256R1 in the same arrays   | classical groups

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include <memory>

int key_share_x25519(WOLFSSL* ssl)
{
    return wolfSSL_UseKeyShare(ssl, WOLFSSL_X25519MLKEM768);
}

int ctx_groups_array(WOLFSSL_CTX* ctx)
{
    int groups[] = {WOLFSSL_SECP256R1MLKEM768, WOLFSSL_X25519MLKEM768, WOLFSSL_ECC_X25519, WOLFSSL_ECC_SECP256R1};
    return wolfSSL_CTX_set_groups(ctx, groups, 4);
}

int ssl_groups_cnsa(WOLFSSL* ssl)
{
    int groups[] = {WOLFSSL_SECP384R1MLKEM1024};
    return wolfSSL_set_groups(ssl, groups, 1);
}

int supported_curve_x448(WOLFSSL_CTX* ctx)
{
    return wolfSSL_CTX_UseSupportedCurve(ctx, WOLFSSL_MLKEM1024X448);
}

int ctx_groups_list(WOLFSSL_CTX* ctx)
{
    return wolfSSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:SecP256r1MLKEM768:X25519");
}

int ssl_curves_list(WOLFSSL* ssl)
{
    return wolfSSL_set1_curves_list(ssl, "secp384r1mlkem1024");
}

int extra_hybrids(WOLFSSL_CTX* ctx)
{
    int groups[] = {WOLFSSL_X25519MLKEM512, WOLFSSL_X448MLKEM768, WOLFSSL_SECP521R1MLKEM1024};
    return wolfSSL_CTX_set_groups(ctx, groups, 3);
}

int legacy_kyber_hybrids(WOLFSSL* ssl)
{
    wolfSSL_UseKeyShare(ssl, WOLFSSL_P256_KYBER_LEVEL1);
    return wolfSSL_set1_groups_list(ssl, "X25519_KYBER_LEVEL3:P256_KYBER_LEVEL1");
}

std::unique_ptr<WOLFSSL_CTX, decltype(&wolfSSL_CTX_free)> uptr_ctx()
{
    std::unique_ptr<WOLFSSL_CTX, decltype(&wolfSSL_CTX_free)> ctx(wolfSSL_CTX_new(wolfTLSv1_3_client_method()),
                                                                &wolfSSL_CTX_free);
    if (ctx)
    {
        wolfSSL_CTX_UseSupportedCurve(ctx.get(), WOLFSSL_X25519MLKEM768);
    }
    return ctx;
}
