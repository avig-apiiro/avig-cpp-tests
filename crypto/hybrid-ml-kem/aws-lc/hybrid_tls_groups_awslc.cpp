// AWS-LC (main 90c8f07, 2026-12): BoringSSL-derived TLS API with all three IETF hybrid groups. Hybrid ML-KEM exists
// only in TLS; there is no hybrid EVP KEM. Names are matched case-SENSITIVELY (strncmp, ssl/ssl_key_share.cc).
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | ctx_group_ids        | SSL_CTX_set1_group_ids + constants SSL_GROUP_X25519_MLKEM768, SSL_GROUP_SECP256R1_MLKEM768 | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | cnsa_group_ids       | SSL_set1_group_ids + constant SSL_GROUP_SECP384R1_MLKEM1024        | ParameterSet=ML-KEM-1024
//   Hybrid-ML-KEM | ctx_groups_by_nid    | SSL_CTX_set1_groups + constants NID_X25519MLKEM768, NID_SecP384r1MLKEM1024 | ParameterSet=ML-KEM-768 (first match)
//   Hybrid-ML-KEM | ctx_groups_list      | SSL_CTX_set1_groups_list arg 2 "SecP384r1MLKEM1024:X25519MLKEM768:P-384" | ParameterSet=ML-KEM-1024 (first match)
//   Hybrid-ML-KEM | ctx_curves_list      | SSL_CTX_set1_curves_list arg 2 "SecP256r1MLKEM768"                 | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ssl_curves_list      | SSL_set1_curves_list arg 2 "X25519MLKEM768:X25519"                 | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | uptr_group_ids       | SSL_CTX_set1_group_ids on bssl::UniquePtr<SSL_CTX>, std::vector of SSL_GROUP_X25519_MLKEM768 | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | legacy_kyber_drafts  | SSL_GROUP_SECP256R1_KYBER768_DRAFT00 / "X25519Kyber768Draft00:SecP256r1Kyber768Draft00" (removed 2026-01) | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   SSL_GROUP_X25519 / SSL_GROUP_SECP384R1 / "P-384"      | classical groups

#include <openssl/nid.h>
#include <openssl/ssl.h>

#include <cstdint>
#include <vector>

int ctx_group_ids(SSL_CTX* ctx)
{
    static const uint16_t kGroups[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_SECP256R1_MLKEM768, SSL_GROUP_X25519};
    return SSL_CTX_set1_group_ids(ctx, kGroups, 3);
}

int cnsa_group_ids(SSL* ssl)
{
    const uint16_t groups[] = {SSL_GROUP_SECP384R1_MLKEM1024, SSL_GROUP_SECP384R1};
    return SSL_set1_group_ids(ssl, groups, 2);
}

int ctx_groups_by_nid(SSL_CTX* ctx)
{
    const int nids[] = {NID_X25519MLKEM768, NID_SecP384r1MLKEM1024, NID_X25519};
    return SSL_CTX_set1_groups(ctx, nids, 3);
}

int ctx_groups_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024:X25519MLKEM768:P-384");
}

int ctx_curves_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_curves_list(ctx, "SecP256r1MLKEM768");
}

int ssl_curves_list(SSL* ssl)
{
    return SSL_set1_curves_list(ssl, "X25519MLKEM768:X25519");
}

bssl::UniquePtr<SSL_CTX> uptr_group_ids()
{
    bssl::UniquePtr<SSL_CTX> ctx(SSL_CTX_new(TLS_method()));
    std::vector<uint16_t> groups{SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519};
    if (ctx)
    {
        SSL_CTX_set1_group_ids(ctx.get(), groups.data(), groups.size());
    }
    return ctx;
}

// AWS-LC from 2023-11 until 2026-01 (PR #2941 "Remove Kyber completely") shipped the Kyber round-3 draft hybrids.
int legacy_kyber_drafts(SSL_CTX* ctx)
{
#if defined(SSL_GROUP_SECP256R1_KYBER768_DRAFT00)
    const uint16_t groups[] = {SSL_GROUP_SECP256R1_KYBER768_DRAFT00, SSL_GROUP_SECP256R1};
    return SSL_CTX_set1_group_ids(ctx, groups, 2);
#else
    return SSL_CTX_set1_groups_list(ctx, "X25519Kyber768Draft00:SecP256r1Kyber768Draft00:X25519");
#endif
}
