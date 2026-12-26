// Mbed TLS / PSA false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   PSA_ECC_FAMILY_TWISTED_EDWARDS + PSA_ALG_PURE_EDDSA (psa_eddsa)    | EdDSA -> DigitalSignature "Edwards-curve"; the only ECC key family that is not EC
//   psa_raw_key_agreement PSA_ALG_FFDH (psa_ffdh)                      | finite-field DH -> DH label (same function, different alg macro)
//   mbedtls_dhm_make_public                                            | finite-field DH -> DH label
//   mbedtls_ssl_conf_groups with MBEDTLS_SSL_IANA_TLS_GROUP_X25519 / _SECP256R1 (tls_groups) | TLS key-share groups -> TlsGroups property

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/dhm.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>

#include <cstdint>

mbedtls_svc_key_id_t psa_eddsa() {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attributes, PSA_ALG_PURE_EDDSA);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS));
    psa_set_key_bits(&attributes, 255);
    mbedtls_svc_key_id_t key = 0;
    psa_generate_key(&attributes, &key);
    return key;
}

psa_status_t psa_ffdh(mbedtls_svc_key_id_t key, const uint8_t* peer, size_t peer_len, uint8_t* out, size_t out_size,
                      size_t* out_len) {
    return psa_raw_key_agreement(PSA_ALG_FFDH, key, peer, peer_len, out, out_size, out_len);
}

int finite_field_dhm(mbedtls_dhm_context* dhm, mbedtls_ctr_drbg_context* drbg, unsigned char* out, size_t len) {
    return mbedtls_dhm_make_public(dhm, 256, out, len, mbedtls_ctr_drbg_random, drbg);
}

void tls_groups(mbedtls_ssl_config* conf) {
    static const uint16_t groups[] = {MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
                                      MBEDTLS_SSL_IANA_TLS_GROUP_NONE};
    mbedtls_ssl_conf_groups(conf, groups);
}
