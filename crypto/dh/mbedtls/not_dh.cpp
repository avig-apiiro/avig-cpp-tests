// False-positive traps for the DH label in Mbed TLS code (3.6 LTS).
// Expected EncryptionAlgorithm usages:
//   (none for DH)
// Expected NOT detected:
//   ecdh_legacy: mbedtls_ecdh_* (mbedtls/ecdh.h)                     | ECDH -> EC; "ecdh" contains "dh"
//   psa_ecdh: PSA_ALG_ECDH / PSA_KEY_TYPE_ECC_KEY_PAIR                | ECDH / X25519 -> EC
//   tls_dh_params: mbedtls_ssl_conf_dh_param_bin / _ctx / mbedtls_ssl_conf_dhm_min_bitlen | TLS config (Types Tls)
//   tls_dhe_suites: mbedtls_ssl_conf_ciphersuites with MBEDTLS_TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 | TLS cipher suite
//   tls_groups: MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE2048 in mbedtls_ssl_conf_groups | TLS group (TlsGroups)
//   Note: in tls_dh_params the MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN macro IS a DH usage (KeyLength=2048) if the
//   implementer matches the macro; the TLS setter itself is not. Decide per RESEARCH.md; the sample marks only the setter.

#include <mbedtls/dhm.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ssl.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

#include <cstdint>

int ecdh_legacy(mbedtls_ecdh_context* ctx)
{
    mbedtls_ecdh_init(ctx);
    return mbedtls_ecdh_setup(ctx, MBEDTLS_ECP_DP_SECP256R1);
}

psa_status_t psa_ecdh(mbedtls_svc_key_id_t own, const uint8_t* peer, size_t peerLen, uint8_t* out, size_t outSize,
                      size_t* outLen)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    return psa_raw_key_agreement(PSA_ALG_ECDH, own, peer, peerLen, out, outSize, outLen);
}

int tls_dh_params(mbedtls_ssl_config* conf)
{
    static const unsigned char p[] = MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN;
    static const unsigned char g[] = MBEDTLS_DHM_RFC7919_FFDHE2048_G_BIN;
    mbedtls_ssl_conf_dhm_min_bitlen(conf, 2048);
    return mbedtls_ssl_conf_dh_param_bin(conf, p, sizeof(p), g, sizeof(g));
}

void tls_dhe_suites(mbedtls_ssl_config* conf)
{
    static const int suites[] = {MBEDTLS_TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
                                 MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 0};
    mbedtls_ssl_conf_ciphersuites(conf, suites);
}

void tls_groups(mbedtls_ssl_config* conf)
{
    static const uint16_t groups[] = {MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_FFDHE2048,
                                      MBEDTLS_SSL_IANA_TLS_GROUP_NONE};
    mbedtls_ssl_conf_groups(conf, groups);
}
