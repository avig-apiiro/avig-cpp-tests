// False-positive traps for AES detection in Mbed TLS 3.6 code: GCM/CCM/KW/PSA modes are cipher-agnostic.
// Expected EncryptionAlgorithm usages:
//   (none for AES in this file)
// Expected NOT detected:
//   mbedtls_gcm_setkey MBEDTLS_CIPHER_ID_ARIA / mbedtls_ccm_setkey MBEDTLS_CIPHER_ID_CAMELLIA | same functions, other cipher
//   mbedtls_cipher_info_from_type MBEDTLS_CIPHER_ARIA_256_GCM / MBEDTLS_CIPHER_CHACHA20_POLY1305 | other ciphers in the same enum
//   mbedtls_cipher_info_from_string "aes-128-cbc" | lookup is strcmp (case-sensitive): returns NULL
//   psa_set_key_type PSA_KEY_TYPE_ARIA / PSA_KEY_TYPE_CHACHA20 / PSA_KEY_TYPE_HMAC with PSA_ALG_GCM etc. | non-AES key types
//   mbedtls_ssl_conf_ciphersuites MBEDTLS_TLS1_3_AES_256_GCM_SHA384 | TLS cipher-suite id (separate TLS detection)

#include <mbedtls/ccm.h>
#include <mbedtls/cipher.h>
#include <mbedtls/gcm.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>

void other_ciphers(const unsigned char key[32])
{
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_ARIA, key, 256);
    mbedtls_gcm_free(&gcm);

    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_CAMELLIA, key, 128);
    mbedtls_ccm_free(&ccm);

    const mbedtls_cipher_info_t* aria = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_ARIA_256_GCM);
    const mbedtls_cipher_info_t* chacha = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20_POLY1305);
    const mbedtls_cipher_info_t* lower = mbedtls_cipher_info_from_string("aes-128-cbc");
    (void)aria;
    (void)chacha;
    (void)lower;
}

void psa_other_key_types()
{
    psa_key_attributes_t a = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&a, PSA_KEY_TYPE_ARIA);
    psa_set_key_algorithm(&a, PSA_ALG_GCM);

    psa_key_attributes_t c = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&c, PSA_KEY_TYPE_CHACHA20);
    psa_set_key_algorithm(&c, PSA_ALG_CHACHA20_POLY1305);

    psa_key_attributes_t h = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&h, PSA_KEY_TYPE_HMAC);
    psa_set_key_algorithm(&h, PSA_ALG_HMAC(PSA_ALG_SHA_256));
}

static const int kSuites[] = {MBEDTLS_TLS1_3_AES_256_GCM_SHA384, 0};

void tls_suites(mbedtls_ssl_config* conf)
{
    mbedtls_ssl_conf_ciphersuites(conf, kSuites);
}
