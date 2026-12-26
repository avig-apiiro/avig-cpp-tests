// Mbed TLS / PSA false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   mbedtls_ecdsa_genkey / mbedtls_ecdsa_write_signature (ecdsa_legacy) | ECDSA -> DigitalSignature "Elliptic Curve" (same MBEDTLS_ECP_DP_* curve enum)
//   PSA_KEY_TYPE_ECC_KEY_PAIR(SECP_R1) + PSA_ALG_ECDSA(...) + psa_sign_hash (psa_ecdsa) | ECDSA; the ECC key type alone is not EC encryption
//   PSA_ECC_FAMILY_TWISTED_EDWARDS + PSA_ALG_PURE_EDDSA (psa_eddsa)    | EdDSA -> DigitalSignature "Edwards-curve"
//   mbedtls_ecp_group_load / mbedtls_ecp_gen_key + MBEDTLS_PK_ECKEY (bare_ec_key) | bare EC key; may back ECDSA
//   psa_raw_key_agreement PSA_ALG_FFDH (psa_ffdh)                      | finite-field DH -> DH label (same function, different alg macro)
//   mbedtls_dhm_make_public                                            | finite-field DH -> DH label
//   mbedtls_ssl_conf_groups with MBEDTLS_SSL_IANA_TLS_GROUP_X25519 / _SECP256R1 (tls_groups) | TLS key-share groups -> TlsGroups property

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/dhm.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>

#include <cstdint>

int ecdsa_legacy(mbedtls_ctr_drbg_context* drbg, const unsigned char hash[32], unsigned char* sig, size_t* sig_len) {
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);
    mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, drbg);
    const int rc = mbedtls_ecdsa_write_signature(&ctx, MBEDTLS_MD_SHA256, hash, 32, sig, MBEDTLS_ECDSA_MAX_LEN, sig_len,
                                                 mbedtls_ctr_drbg_random, drbg);
    mbedtls_ecdsa_free(&ctx);
    return rc;
}

psa_status_t psa_ecdsa(const uint8_t hash[32], uint8_t* sig, size_t sig_size, size_t* sig_len) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    mbedtls_svc_key_id_t key = 0;
    psa_generate_key(&attributes, &key);
    return psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 32, sig, sig_size, sig_len);
}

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

int bare_ec_key(mbedtls_pk_context* pk, mbedtls_ctr_drbg_context* drbg) {
    mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    return mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP384R1, mbedtls_pk_ec(*pk), mbedtls_ctr_drbg_random, drbg);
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
