// BoringSSL: false-positive traps for ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none for ML-KEM)
// Expected NOT detected:
//   EVP_kem_xwing / EVP_pkey_xwing                 | X-Wing = ML-KEM-768 + X25519 hybrid -> "Hybrid-ML-KEM"
//   EVP_PKEY_XWING                                 | hybrid key id -> "Hybrid-ML-KEM"
//   SSL_GROUP_X25519_MLKEM768 (SSL_CTX_set1_group_ids) | TLS hybrid group -> TLS configs / "Hybrid-ML-KEM"
//   SSL_CTX_set1_groups_list "X25519MLKEM768:MLKEM1024" | TLS group names -> TLS configs, not EncryptionAlgorithm
//   SSL_GROUP_MLKEM1024                            | TLS group id (pure ML-KEM) -> TLS configs (TlsGroups) (TLS-only symbol = proof of TLS), see RESEARCH.md "TLS groups"
//   MLDSA65_generate_key / MLDSA65_private_key      | ML-DSA signature, "MLDSA" vs "MLKEM"
//   EVP_pkey_ml_dsa_65                             | ML-DSA signature key
//   EVP_kem_dhkem_x25519_hkdf_sha256               | classic DHKEM (EC label, not ML-KEM)

#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/mldsa.h>
#include <openssl/ssl.h>

#include <cstdint>
#include <vector>

bssl::UniquePtr<EVP_PKEY> xwing_keygen()
{
    return bssl::UniquePtr<EVP_PKEY>(EVP_PKEY_generate_from_alg(EVP_pkey_xwing()));
}

std::vector<uint8_t> xwing_encap(const EVP_PKEY* peer)
{
    const EVP_KEM* kem = EVP_kem_xwing();
    std::vector<uint8_t> ct(EVP_KEM_ciphertext_len(kem));
    std::vector<uint8_t> ss(EVP_KEM_secret_len(kem));
    EVP_KEM_encap(kem, ct.data(), ct.size(), ss.data(), ss.size(), peer);
    return ct;
}

bool is_xwing(const EVP_PKEY* key)
{
    return EVP_PKEY_id(key) == EVP_PKEY_XWING;
}

bool tls_groups(SSL_CTX* ctx)
{
    static const uint16_t kGroups[] = {SSL_GROUP_X25519_MLKEM768, SSL_GROUP_MLKEM1024, SSL_GROUP_X25519};
    return SSL_CTX_set1_group_ids(ctx, kGroups, 3) && SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:MLKEM1024");
}

bool mldsa_keygen(uint8_t (&pub)[MLDSA65_PUBLIC_KEY_BYTES], uint8_t (&seed)[MLDSA_SEED_BYTES])
{
    MLDSA65_private_key priv;
    return MLDSA65_generate_key(pub, seed, &priv) == 1;
}

bssl::UniquePtr<EVP_PKEY> mldsa_evp_keygen()
{
    return bssl::UniquePtr<EVP_PKEY>(EVP_PKEY_generate_from_alg(EVP_pkey_ml_dsa_65()));
}

std::vector<uint8_t> dhkem_encap(const EVP_PKEY* peer)
{
    const EVP_KEM* kem = EVP_kem_dhkem_x25519_hkdf_sha256();
    std::vector<uint8_t> ct(EVP_KEM_ciphertext_len(kem));
    std::vector<uint8_t> ss(EVP_KEM_secret_len(kem));
    EVP_KEM_encap(kem, ct.data(), ct.size(), ss.data(), ss.size(), peer);
    return ct;
}
