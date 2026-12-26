// OpenSSL 3.5+: false-positive traps for Hybrid-ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none with Hybrid-ML-KEM; the ML-KEM / EC rows that these lines produce belong to other configs)
// Expected NOT detected:
//   SSL_CTX_set1_groups_list "MLKEM768:X25519"                         | pure ML-KEM group (ML-KEM label) + plain X25519 (EC label)
//   SSL_CTX_set1_groups_list "X25519:secp256r1:x448"                   | classical groups only
//   SSL_CTX_set1_groups_list "DEFAULT"                                 | built-in default list contains X25519MLKEM768, but no name in code; not detectable
//   SSL_CTX_set1_groups_list "DEFAULT:-X25519MLKEM768:-SecP256r1MLKEM768" | '-' prefix REMOVES the group; must not match a name preceded by '-'
//   EVP_PKEY_CTX_new_from_name "ML-KEM-768" / EVP_KEM_fetch "MLKEM1024"  | pure ML-KEM (ML-KEM label)
//   EVP_PKEY_Q_keygen "X25519"                                         | plain X25519 (EC label)
//   SSL_CTX_set1_groups_list "p256_frodo640aes:x25519_hqc1:p256_bikel1" | oqs-provider hybrids with FrodoKEM / HQC / BIKE, not ML-KEM
//   EVP_PKEY_is_a(pkey, "X25519MLKEM768")                              | type check on an existing key, not a use
//   SSL_get0_group_name / SSL_group_to_name                            | reads the negotiated group
//   std::fprintf(stderr, "... X25519MLKEM768 ...")                     | name inside a log message, not a crypto call

#include <openssl/evp.h>
#include <openssl/ssl.h>

#include <cstdio>
#include <cstring>

int pure_mlkem_group(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "MLKEM768:X25519");
}

int classical_groups(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "X25519:secp256r1:x448");
}

int default_groups(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "DEFAULT");
}

int default_without_hybrids(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "DEFAULT:-X25519MLKEM768:-SecP256r1MLKEM768");
}

EVP_PKEY_CTX* pure_mlkem_key()
{
    return EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
}

EVP_KEM* pure_mlkem_kem()
{
    return EVP_KEM_fetch(nullptr, "MLKEM1024", nullptr);
}

EVP_PKEY* plain_x25519()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
}

int other_pq_hybrids(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "p256_frodo640aes:x25519_hqc1:p256_bikel1");
}

bool is_hybrid_key(const EVP_PKEY* pkey)
{
    return EVP_PKEY_is_a(pkey, "X25519MLKEM768") == 1;
}

void log_negotiated_group(SSL* ssl)
{
    const char* name = SSL_get0_group_name(ssl);
    if (name != nullptr && std::strcmp(name, "X25519MLKEM768") == 0)
    {
        std::fprintf(stderr, "negotiated hybrid group X25519MLKEM768\n");
    }
    std::printf("%s\n", SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl)));
}
