// OpenSSL 3.5+: false-positive traps for ML-KEM. None of these is a use of the "ML-KEM" label.
// Expected EncryptionAlgorithm usages:
//   (none for ML-KEM)
// Expected NOT detected:
//   EVP_PKEY_Q_keygen arg 3 "X25519MLKEM768"               | hybrid KEM -> separate "Hybrid-ML-KEM" label
//   EVP_PKEY_CTX_new_from_name arg 2 "SecP256r1MLKEM768"   | hybrid KEM -> "Hybrid-ML-KEM"
//   EVP_PKEY_CTX_new_from_name arg 2 "SecP384r1MLKEM1024"  | hybrid KEM -> "Hybrid-ML-KEM"
//   EVP_KEM_fetch arg 2 "X448MLKEM1024"                    | hybrid KEM -> "Hybrid-ML-KEM"
//   SSL_CTX_set1_groups_list "X25519MLKEM768:X25519"      | TLS group list -> TLS configs (TlsGroups), hybrid
//   SSL_CTX_set1_groups_list "MLKEM768"                    | TLS group setter argument = proof of TLS -> TLS configs (TlsGroups), see RESEARCH.md "TLS groups"
//   EVP_PKEY_Q_keygen arg 3 "ML-DSA-65"                    | ML-DSA signature (FIPS 204), not a KEM
//   EVP_PKEY_CTX_new_from_name arg 2 "SLH-DSA-SHA2-128s"  | SLH-DSA signature
//   EVP_PKEY_CTX_set_kem_op arg 2 "RSASVE"                 | RSA-KEM through the same generic encapsulate API
//   EVP_PKEY_CTX_set_kem_op arg 2 "DHKEM"                  | EC/X25519 DHKEM through the same generic encapsulate API
//   EVP_PKEY_encapsulate_init / EVP_PKEY_encapsulate       | generic, key type unknown at the call site
//   EVP_PKEY_Q_keygen arg 3 "ML-KEM"                        | not an OpenSSL key type (fails at runtime); a match is tolerable, see RESEARCH.md
//   kLogTag "ML-KEM-768 handshake"                          | string that only mentions ML-KEM, not passed to a crypto API

#include <openssl/evp.h>
#include <openssl/ssl.h>

#include <cstdio>

EVP_PKEY* hybrid_x25519_keygen()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519MLKEM768");
}

EVP_PKEY_CTX* hybrid_p256_ctx()
{
    return EVP_PKEY_CTX_new_from_name(nullptr, "SecP256r1MLKEM768", nullptr);
}

EVP_PKEY_CTX* hybrid_p384_ctx()
{
    return EVP_PKEY_CTX_new_from_name(nullptr, "SecP384r1MLKEM1024", nullptr);
}

bool hybrid_x448_fetch()
{
    EVP_KEM* kem = EVP_KEM_fetch(nullptr, "X448MLKEM1024", nullptr);
    const bool ok = kem != nullptr;
    EVP_KEM_free(kem);
    return ok;
}

bool configure_tls_groups(SSL_CTX* ctx)
{
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519") != 1)
    {
        return false;
    }
    return SSL_CTX_set1_groups_list(ctx, "MLKEM768") == 1;
}

EVP_PKEY* mldsa_keygen()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65");
}

EVP_PKEY_CTX* slhdsa_ctx()
{
    return EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHA2-128s", nullptr);
}

int rsa_kem_encapsulate(EVP_PKEY* rsaKey, unsigned char* ct, size_t* ctLen, unsigned char* secret, size_t* secretLen)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, rsaKey, nullptr);
    int rc = 0;
    if (ctx != nullptr && EVP_PKEY_encapsulate_init(ctx, nullptr) > 0 && EVP_PKEY_CTX_set_kem_op(ctx, "RSASVE") > 0)
    {
        rc = EVP_PKEY_encapsulate(ctx, ct, ctLen, secret, secretLen);
    }
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

int dhkem_encapsulate(EVP_PKEY* x25519Key, unsigned char* ct, size_t* ctLen, unsigned char* secret, size_t* secretLen)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, x25519Key, nullptr);
    int rc = 0;
    if (ctx != nullptr && EVP_PKEY_encapsulate_init(ctx, nullptr) > 0 && EVP_PKEY_CTX_set_kem_op(ctx, "DHKEM") > 0)
    {
        rc = EVP_PKEY_encapsulate(ctx, ct, ctLen, secret, secretLen);
    }
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

EVP_PKEY* bare_family_name()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM");
}

void log_handshake()
{
    static const char* kLogTag = "ML-KEM-768 handshake";
    std::puts(kLogTag);
}
