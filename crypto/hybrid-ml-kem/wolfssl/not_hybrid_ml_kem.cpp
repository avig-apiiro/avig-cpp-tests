// wolfSSL: false-positive traps for Hybrid-ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none with Hybrid-ML-KEM)
// Expected NOT detected:
//   WOLFSSL_ML_KEM_768 / WOLFSSL_ML_KEM_1024 / "ML_KEM_768" / "MLKEM1024" | pure ML-KEM groups (ML-KEM label)
//   WOLFSSL_KYBER_LEVEL3 / "KYBER_LEVEL5"                                 | pure Kyber round-3 groups (ML-KEM label)
//   WOLFSSL_ECC_X25519 / "X25519"                                         | plain X25519 (EC label)
//   wolfSSL_get_curve_name                                                | reads the negotiated group
//   wolfSSL_NoKeyShares                                                   | algorithm-agnostic

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include <cstdio>

int pure_mlkem_groups(WOLFSSL_CTX* ctx)
{
    int groups[] = {WOLFSSL_ML_KEM_768, WOLFSSL_ML_KEM_1024};
    wolfSSL_CTX_set_groups(ctx, groups, 2);
    return wolfSSL_CTX_set1_groups_list(ctx, "ML_KEM_768:MLKEM1024");
}

int pure_kyber_groups(WOLFSSL* ssl)
{
    wolfSSL_UseKeyShare(ssl, WOLFSSL_KYBER_LEVEL3);
    return wolfSSL_set1_groups_list(ssl, "KYBER_LEVEL5");
}

int plain_x25519(WOLFSSL* ssl)
{
    wolfSSL_NoKeyShares(ssl);
    wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_X25519);
    return wolfSSL_set1_groups_list(ssl, "X25519");
}

void report_group(WOLFSSL* ssl)
{
    std::printf("%s\n", wolfSSL_get_curve_name(ssl));
}
