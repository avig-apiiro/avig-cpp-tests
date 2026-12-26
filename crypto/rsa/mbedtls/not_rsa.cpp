// Mbed TLS false-positive traps for RSA (3.6 headers).
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY) / MBEDTLS_PK_ECDSA                | EC keys
//   psa_set_key_type PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1)             | ECC
//   psa_sign_hash PSA_ALG_ECDSA(PSA_ALG_SHA_256) / PSA_ALG_DETERMINISTIC_ECDSA      | ECDSA
//   mbedtls_ssl_conf_ciphersuites {MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}   | TLS cipher-suite id -> TLS detection, not EncryptionAlgorithm RSA
//   mbedtls_ssl_conf_sig_algs {MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA256, ...}          | TLS signature schemes -> TLS detection
//   MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED / MBEDTLS_RSA_C config macros             | build configuration, not a use
//   MBEDTLS_ERR_RSA_BAD_INPUT_DATA error code comparison                             | error code only

#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

#include <cstdint>

int ec_pk_setup(mbedtls_pk_context* a, mbedtls_pk_context* b)
{
    mbedtls_pk_setup(a, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    return mbedtls_pk_setup(b, mbedtls_pk_info_from_type(MBEDTLS_PK_ECDSA));
}

mbedtls_svc_key_id_t ecc_psa(const uint8_t* hash, size_t hash_len, uint8_t* sig, size_t sig_size, size_t* sig_len)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    psa_generate_key(&attr, &key);
    psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, hash_len, sig, sig_size, sig_len);
    psa_sign_hash(key, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_256), hash, hash_len, sig, sig_size, sig_len);
    return key;
}

static const int kSuites[] = {MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0};
static const uint16_t kSigAlgs[] = {MBEDTLS_TLS1_3_SIG_RSA_PSS_RSAE_SHA256, MBEDTLS_TLS1_3_SIG_ECDSA_SECP256R1_SHA256,
                                    MBEDTLS_TLS1_3_SIG_NONE};

void configure_tls(mbedtls_ssl_config* conf)
{
    mbedtls_ssl_conf_ciphersuites(conf, kSuites);
    mbedtls_ssl_conf_sig_algs(conf, kSigAlgs);
}

bool rsa_config_and_errors(int rc)
{
#if defined(MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED) && defined(MBEDTLS_RSA_C)
    const bool compiled_in = true;
#else
    const bool compiled_in = false;
#endif
    return compiled_in && rc == MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
}
