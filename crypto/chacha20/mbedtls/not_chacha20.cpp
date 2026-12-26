// Expected EncryptionAlgorithm usages:
//   (none with label ChaCha20)
// Expected NOT detected:
//   mbedtls_chachapoly_init / _setkey / _encrypt_and_tag | ChaCha20-Poly1305 AEAD - separate label
//   MBEDTLS_CIPHER_CHACHA20_POLY1305                     | AEAD cipher type; contains MBEDTLS_CIPHER_CHACHA20 as a prefix
//   mbedtls_cipher_info_from_string("CHACHA20-POLY1305") | AEAD string; contains "CHACHA20" as a prefix
//   mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_CHACHAPOLY) | same cipher id, AEAD mode
//   PSA_ALG_CHACHA20_POLY1305                            | PSA AEAD algorithm; its key type is also PSA_KEY_TYPE_CHACHA20, so that constant alone is ambiguous
//   MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256              | TLS suite id

#include <mbedtls/chachapoly.h>
#include <mbedtls/cipher.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

int aead_direct(const unsigned char key[32], const unsigned char nonce[12], const unsigned char *in, size_t len,
                unsigned char *out, unsigned char tag[16])
{
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    mbedtls_chachapoly_setkey(&ctx, key);
    int rc = mbedtls_chachapoly_encrypt_and_tag(&ctx, len, nonce, nullptr, 0, in, out, tag);
    mbedtls_chachapoly_free(&ctx);
    return rc;
}

void aead_generic()
{
    const mbedtls_cipher_info_t *a = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20_POLY1305);
    const mbedtls_cipher_info_t *b = mbedtls_cipher_info_from_string("CHACHA20-POLY1305");
    const mbedtls_cipher_info_t *c = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_CHACHAPOLY);
    (void)a;
    (void)b;
    (void)c;
}

psa_algorithm_t aead_psa()
{
    return PSA_ALG_CHACHA20_POLY1305;
}

int tls_suite()
{
    return MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256;
}
