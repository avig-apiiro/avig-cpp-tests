// PSA Crypto API (Mbed TLS 3.6 psa/crypto.h, and the only API in Mbed TLS 4.x / TF-PSA-Crypto 1.x): ECDSA and bare EC
// key generation. Under the Go/.NET scope both are EC.
// ECDSA is named by the algorithm macros PSA_ALG_ECDSA(hash), PSA_ALG_DETERMINISTIC_ECDSA(hash) and PSA_ALG_ECDSA_ANY,
// in psa_set_key_algorithm (arg 2) and psa_sign_hash / psa_verify_hash / psa_sign_message / psa_verify_message (arg 2).
// A bare EC key is named by the key type PSA_KEY_TYPE_ECC_KEY_PAIR(family) / PSA_KEY_TYPE_ECC_PUBLIC_KEY(family) in
// psa_set_key_type, for every family except PSA_ECC_FAMILY_TWISTED_EDWARDS (EdDSA, see not_ec.cpp). MONTGOMERY keys
// are X25519/X448, which are EC too. The curve is family + psa_set_key_bits, as for ECDH (MONTGOMERY + 255 = X25519).
// Expected EncryptionAlgorithm usages:
//   EC | psa_ecdsa                 | PSA_ALG_ECDSA(PSA_ALG_SHA_256) + PSA_KEY_TYPE_ECC_KEY_PAIR(SECP_R1) | Curve=SECP_R1/256 (-> P-256) KeyLength=256 CryptoFunction=keygen,sign
//   EC | psa_deterministic_verify  | PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_384)        | Curve not visible (key from caller) CryptoFunction=verify
//   EC | psa_ecdsa_public_import   | PSA_KEY_TYPE_ECC_PUBLIC_KEY(BRAINPOOL_P_R1) + PSA_ALG_ECDSA_ANY | Curve=BRAINPOOL_P_R1/384 (-> brainpoolP384r1) KeyLength=384 CryptoFunction=verify
//   EC | psa_bare_ec_keygen        | PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1)  | Curve=SECP_K1/256 (-> secp256k1) KeyLength=256 CryptoFunction=keygen
//   EC | psa_bare_x25519_keygen    | PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY) | Curve=MONTGOMERY/255 (-> X25519) KeyLength=255 CryptoFunction=keygen
//   EC | kEcdsaSha256              | constexpr psa_algorithm_t = PSA_ALG_ECDSA(PSA_ALG_SHA_256) | Curve not visible
// Expected NOT detected:
//   psa_generate_key / psa_import_key / psa_destroy_key / psa_sign_hash with a non-EC alg | key-type agnostic
//   PSA_ALG_SHA_256 / PSA_ALG_SHA_384 inside the ECDSA macro                             | hash labels

#include <psa/crypto.h>

#include <cstdint>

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

psa_status_t psa_deterministic_verify(mbedtls_svc_key_id_t key, const uint8_t hash[48], const uint8_t* sig,
                                      size_t sig_len) {
    return psa_verify_hash(key, PSA_ALG_DETERMINISTIC_ECDSA(PSA_ALG_SHA_384), hash, 48, sig, sig_len);
}

psa_status_t psa_ecdsa_public_import(const uint8_t* point, size_t point_len, const uint8_t hash[48],
                                     const uint8_t* sig, size_t sig_len) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_BRAINPOOL_P_R1));
    psa_set_key_bits(&attributes, 384);
    mbedtls_svc_key_id_t key = 0;
    psa_import_key(&attributes, point, point_len, &key);
    const psa_status_t status = psa_verify_hash(key, PSA_ALG_ECDSA_ANY, hash, 48, sig, sig_len);
    psa_destroy_key(key);
    return status;
}

mbedtls_svc_key_id_t psa_bare_ec_keygen() {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_EXPORT);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1));
    psa_set_key_bits(&attributes, 256);
    mbedtls_svc_key_id_t key = 0;
    psa_generate_key(&attributes, &key);
    return key;
}

mbedtls_svc_key_id_t psa_bare_x25519_keygen() {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_EXPORT);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attributes, 255);
    mbedtls_svc_key_id_t key = 0;
    psa_generate_key(&attributes, &key);
    return key;
}

inline constexpr psa_algorithm_t kEcdsaSha256 = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
