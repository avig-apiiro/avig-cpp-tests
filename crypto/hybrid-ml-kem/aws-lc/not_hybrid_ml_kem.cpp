// AWS-LC: false-positive traps for Hybrid-ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none with Hybrid-ML-KEM)
// Expected NOT detected:
//   SSL_GROUP_MLKEM768 / SSL_GROUP_MLKEM1024               | pure ML-KEM TLS groups (ML-KEM label)
//   "MLKEM768:ML-KEM-1024" in SSL_CTX_set1_groups_list     | pure ML-KEM group names and aliases (ML-KEM label)
//   EVP_PKEY_CTX_new_id(EVP_PKEY_KEM) + EVP_PKEY_CTX_kem_set_params(NID_MLKEM768) | pure ML-KEM EVP KEM (ML-KEM label)
//   SSL_GROUP_X25519 / "X25519"                              | plain X25519 (EC label)

#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/ssl.h>

#include <cstdint>

int pure_mlkem_group_ids(SSL_CTX* ctx)
{
    const uint16_t groups[] = {SSL_GROUP_MLKEM768, SSL_GROUP_MLKEM1024};
    return SSL_CTX_set1_group_ids(ctx, groups, 2);
}

int pure_mlkem_group_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "MLKEM768:ML-KEM-1024");
}

EVP_PKEY* pure_mlkem_keygen()
{
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, nullptr);
    if (ctx != nullptr && EVP_PKEY_CTX_kem_set_params(ctx, NID_MLKEM768) && EVP_PKEY_keygen_init(ctx))
    {
        EVP_PKEY_keygen(ctx, &pkey);
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

int plain_x25519(SSL_CTX* ctx)
{
    const uint16_t groups[] = {SSL_GROUP_X25519};
    SSL_CTX_set1_group_ids(ctx, groups, 1);
    return SSL_CTX_set1_groups_list(ctx, "X25519");
}
