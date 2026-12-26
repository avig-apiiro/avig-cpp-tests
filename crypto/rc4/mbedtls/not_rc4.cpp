// False-positive traps for Mbed TLS 2.28 RC4 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label RC4)
// Expected NOT detected:
//   PSA_KEY_TYPE_CHACHA20 + PSA_ALG_STREAM_CIPHER          | ChaCha20 (same PSA stream-cipher algorithm id)
//   MBEDTLS_CIPHER_CHACHA20 / "CHACHA20"                   | other stream cipher in the cipher layer
//   MBEDTLS_TLS_RSA_WITH_RC4_128_SHA in a ciphersuite list | TLS cipher-suite id (TLS CBOM)
//   mbedtls_ssl_get_ciphersuite_id("TLS-RSA-WITH-RC4-128-SHA") | TLS cipher-suite string
//   mbedtls_ssl_conf_arc4_support(conf, MBEDTLS_SSL_ARC4_DISABLED) | TLS policy switch
//   MBEDTLS_REMOVE_ARC4_CIPHERSUITES                       | config macro

#include <mbedtls/cipher.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

psa_status_t psa_import_chacha20_key(const unsigned char (&key)[32], mbedtls_svc_key_id_t *id)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_CHACHA20);
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_STREAM_CIPHER);
    return psa_import_key(&attributes, key, sizeof(key), id);
}

const mbedtls_cipher_info_t *chacha20_info(bool by_name)
{
    if (by_name) {
        return mbedtls_cipher_info_from_string("CHACHA20");
    }
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20);
}

static const int kLegacySuites[] = {MBEDTLS_TLS_RSA_WITH_RC4_128_SHA, MBEDTLS_TLS_RSA_WITH_AES_128_CBC_SHA, 0};

void configure_tls(mbedtls_ssl_config *conf)
{
    mbedtls_ssl_conf_ciphersuites(conf, kLegacySuites);
    mbedtls_ssl_conf_arc4_support(conf, MBEDTLS_SSL_ARC4_DISABLED);
}

int suite_id_by_name()
{
    return mbedtls_ssl_get_ciphersuite_id("TLS-RSA-WITH-RC4-128-SHA");
}

#if defined(MBEDTLS_REMOVE_ARC4_CIPHERSUITES)
constexpr bool kArc4SuitesRemoved = true;
#else
constexpr bool kArc4SuitesRemoved = false;
#endif

bool arc4_suites_removed()
{
    return kArc4SuitesRemoved;
}
