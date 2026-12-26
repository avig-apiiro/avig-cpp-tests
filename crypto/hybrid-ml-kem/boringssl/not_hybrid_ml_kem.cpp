// BoringSSL: false-positive traps for Hybrid-ML-KEM.
// Expected EncryptionAlgorithm usages:
//   (none with Hybrid-ML-KEM)
// Expected NOT detected:
//   SSL_GROUP_MLKEM1024 / NID_ML_KEM_1024 / "MLKEM1024"         | pure ML-KEM-1024 TLS group (ML-KEM label)
//   MLKEM768_generate_key / MLKEM768_encap (openssl/mlkem)      | pure ML-KEM (ML-KEM label)
//   EVP_hpke_mlkem768 / EVP_hpke_mlkem1024                      | pure ML-KEM HPKE KEMs (ML-KEM label)
//   X25519_keypair / X25519 (openssl/curve25519)                | plain X25519 (EC label)
//   EVP_hpke_x25519_hkdf_sha256                                 | DHKEM(X25519) (EC label)
//   SSL_get_group_id / SSL_get_group_name                        | read the negotiated group
//   "x25519mlkem768" in SSL_CTX_set1_groups_list                 | BoringSSL rejects lower case at run time; still the
//                                                                 hybrid's intent, so a case-insensitive rule matching
//                                                                 it is acceptable. Listed here only to document it.

#include <openssl/curve25519.h>
#include <openssl/hpke.h>
#include <openssl/mlkem.h>
#include <openssl/ssl.h>

#include <cstdint>
#include <cstdio>

int pure_mlkem_group(SSL_CTX* ctx)
{
    static const uint16_t kGroups[] = {SSL_GROUP_MLKEM1024};
    return SSL_CTX_set1_group_ids(ctx, kGroups, 1);
}

int pure_mlkem_group_list(SSL_CTX* ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "MLKEM1024:P-384");
}

void pure_mlkem_primitive(uint8_t publicKey[MLKEM768_PUBLIC_KEY_BYTES], MLKEM768_private_key* privateKey)
{
    MLKEM768_generate_key(publicKey, nullptr, privateKey);
}

const EVP_HPKE_KEM* pure_mlkem_hpke()
{
    return EVP_hpke_mlkem768();
}

void plain_x25519(uint8_t publicKey[32], uint8_t privateKey[32])
{
    X25519_keypair(publicKey, privateKey);
}

const EVP_HPKE_KEM* dhkem_x25519()
{
    return EVP_hpke_x25519_hkdf_sha256();
}

void report_group(const SSL* ssl)
{
    std::printf("group %u %s\n", SSL_get_group_id(ssl), SSL_get_group_name(SSL_get_group_id(ssl)));
}
