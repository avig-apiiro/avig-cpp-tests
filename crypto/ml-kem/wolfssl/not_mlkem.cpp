// wolfSSL: false-positive traps for ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none for ML-KEM)
// Expected NOT detected:
//   wc_MlDsaKey_Init / wc_MlDsaKey_SetParams(WC_ML_DSA_65) / wc_MlDsaKey_MakeKey | ML-DSA signature ("MlDsa" vs "MlKem")
//   wolfSSL_UseKeyShare arg 2 WOLFSSL_X25519MLKEM768          | TLS hybrid group -> TLS configs / "Hybrid-ML-KEM"
//   wolfSSL_UseKeyShare arg 2 WOLFSSL_ML_KEM_768              | TLS group (pure ML-KEM) -> TLS configs (TlsGroups) (TLS-only symbol = proof of TLS), see RESEARCH.md "TLS groups"
//   wolfSSL_CTX_set_groups {WOLFSSL_X25519MLKEM768, WOLFSSL_ML_KEM_768} | TLS group ids -> TLS configs
//   (with OPENSSL_EXTRA, wolfSSL_CTX_set1_groups_list also takes "X25519MLKEM768" / "ML_KEM_768" / "MLKEM768")

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

int mldsa_keygen(WC_RNG* rng)
{
    wc_MlDsaKey key;
    int rc = wc_MlDsaKey_Init(&key, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_MlDsaKey_SetParams(&key, WC_ML_DSA_65);
    }
    if (rc == 0)
    {
        rc = wc_MlDsaKey_MakeKey(&key, rng);
    }
    wc_MlDsaKey_Free(&key);
    return rc;
}

int tls_key_shares(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    int rc = wolfSSL_UseKeyShare(ssl, WOLFSSL_X25519MLKEM768);
    if (rc == WOLFSSL_SUCCESS)
    {
        rc = wolfSSL_UseKeyShare(ssl, WOLFSSL_ML_KEM_768);
    }
    if (rc == WOLFSSL_SUCCESS)
    {
        int groups[] = {WOLFSSL_X25519MLKEM768, WOLFSSL_ML_KEM_768};
        rc = wolfSSL_CTX_set_groups(ctx, groups, 2);
    }
    return rc;
}
