// BoringSSL (main, 2026-12): hybrid TLS groups by SSL_GROUP_* id (preferred API), by NID, or by name string.
// Names are matched case-SENSITIVELY (strncmp in ssl/ssl_key_share.cc): "X25519MLKEM768" works, "x25519mlkem768" fails.
// X25519MLKEM768 is in BoringSSL's default group list, so code that sets nothing still negotiates it (not detectable).
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | ctx_group_ids             | SSL_CTX_set1_group_ids + constant SSL_GROUP_X25519_MLKEM768      | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ssl_group_ids_with_flags  | SSL_set1_group_ids_with_flags + constant SSL_GROUP_X25519_MLKEM768 | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | std_array_group_ids       | SSL_CTX_set1_group_ids + constant SSL_GROUP_X25519_MLKEM768 in std::array | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ctx_groups_by_nid         | SSL_CTX_set1_groups + constant NID_X25519MLKEM768               | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ctx_groups_list           | SSL_CTX_set1_groups_list arg 2 "X25519MLKEM768:X25519"          | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | ssl_groups_list_uptr     | SSL_set1_groups_list arg 2 "X25519MLKEM768" on bssl::UniquePtr<SSL> | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | legacy_kyber_draft        | SSL_GROUP_X25519_KYBER768_DRAFT00 / "X25519Kyber768Draft00" (removed 2026-07; old vendored BoringSSL) | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   SSL_GROUP_X25519 / SSL_GROUP_SECP256R1 in the same arrays   | classical groups (each array still detects once, for the hybrid id)
//   SSL_GROUP_FLAG_EQUAL_PREFERENCE_WITH_NEXT                    | flag, not an algorithm

#include <openssl/nid.h>
#include <openssl/ssl.h>

#include <array>
#include <cstdint>

int ctx_group_ids(SSL_CTX* ctx)
{
    static const uint16_t kGroups[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519, SSL_GROUP_SECP256R1};
    return SSL_CTX_set1_group_ids(ctx, kGroups, sizeof(kGroups) / sizeof(kGroups[0]));
}

int ssl_group_ids_with_flags(SSL* ssl)
{
    const uint16_t groups[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519};
    const uint32_t flags[] = {SSL_GROUP_FLAG_EQUAL_PREFERENCE_WITH_NEXT, 0};
    return SSL_set1_group_ids_with_flags(ssl, groups, flags, 2);
}

int std_array_group_ids(SSL_CTX* ctx)
{
    constexpr std::array<uint16_t, 2> groups{SSL_GROUP_X25519_MLKEM768, SSL_GROUP_SECP384R1};
    return SSL_CTX_set1_group_ids(ctx, groups.data(), groups.size());
}

int ctx_groups_by_nid(SSL_CTX* ctx)
{
    const int nids[] = {NID_X25519MLKEM768, NID_X25519};
    return SSL_CTX_set1_groups(ctx, nids, 2);
}

int ctx_groups_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
}

bssl::UniquePtr<SSL> ssl_groups_list_uptr(SSL_CTX* ctx)
{
    bssl::UniquePtr<SSL> ssl(SSL_new(ctx));
    if (ssl)
    {
        SSL_set1_groups_list(ssl.get(), "X25519MLKEM768");
    }
    return ssl;
}

// Older BoringSSL (and Chromium/Envoy forks of it) had the pre-standard Kyber hybrid; projects pinned to such a
// revision still write it, typically behind a feature check.
int legacy_kyber_draft(SSL_CTX* ctx)
{
#if defined(SSL_GROUP_X25519_KYBER768_DRAFT00)
    static const uint16_t kGroups[] = {SSL_GROUP_X25519_KYBER768_DRAFT00, SSL_GROUP_X25519};
    return SSL_CTX_set1_group_ids(ctx, kGroups, 2);
#else
    return SSL_CTX_set1_groups_list(ctx, "X25519Kyber768Draft00:X25519");
#endif
}
