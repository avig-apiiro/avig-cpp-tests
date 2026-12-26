// Expected EncryptionAlgorithm usages:
//   (none with label ChaCha20)
// Expected NOT detected:
//   EVP_chacha20_poly1305                            | ChaCha20-Poly1305 AEAD - separate label, must not match ChaCha20
//   EVP_CIPHER_fetch(..., "ChaCha20-Poly1305", ...)  | AEAD string; a "ChaCha20" prefix/substring regex would wrongly match
//   EVP_get_cipherbyname(SN_chacha20_poly1305)       | AEAD
//   EVP_get_cipherbynid(NID_chacha20_poly1305)       | AEAD
//   OSSL_HPKE_AEAD_ID_CHACHA_POLY1305                | HPKE AEAD id
//   SSL_CTX_set_ciphersuites("TLS_CHACHA20_POLY1305_SHA256") | TLS 1.3 suite (ChaCha20-Poly1305), TLS config not cipher use
//   SSL_CTX_set_cipher_list("ECDHE-RSA-CHACHA20-POLY1305")   | TLS 1.2 suite string
//   SSL_OP_PRIORITIZE_CHACHA                         | TLS option flag
//   EVP_CIPHER_is_a(c, "ChaCha20")                   | name comparison, not a use
//   EVP_CIPHER_get_nid(c) == NID_chacha20            | NID comparison, not a use
//   chacha20_state / my_chacha20_helper              | user identifiers containing the substring

#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>

const EVP_CIPHER *aead_getter()
{
    return EVP_chacha20_poly1305();
}

EVP_CIPHER *aead_fetch()
{
    return EVP_CIPHER_fetch(nullptr, "ChaCha20-Poly1305", nullptr);
}

const EVP_CIPHER *aead_by_name()
{
    return EVP_get_cipherbyname(SN_chacha20_poly1305);
}

const EVP_CIPHER *aead_by_nid()
{
    return EVP_get_cipherbynid(NID_chacha20_poly1305);
}

OSSL_HPKE_SUITE hpke_suite()
{
    OSSL_HPKE_SUITE suite = OSSL_HPKE_SUITE_DEFAULT;
    suite.aead_id = OSSL_HPKE_AEAD_ID_CHACHA_POLY1305;
    return suite;
}

void tls_config(SSL_CTX *ctx)
{
    SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256");
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-CHACHA20-POLY1305");
    SSL_CTX_set_options(ctx, SSL_OP_PRIORITIZE_CHACHA);
}

bool is_chacha(const EVP_CIPHER *c)
{
    return EVP_CIPHER_is_a(c, "ChaCha20") || EVP_CIPHER_get_nid(c) == NID_chacha20;
}

struct chacha20_state {
    unsigned char key[32];
};

int my_chacha20_helper(chacha20_state *s)
{
    return s->key[0];
}
