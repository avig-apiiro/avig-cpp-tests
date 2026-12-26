// PSA Crypto API (Mbed TLS 3.6 psa/crypto.h, and the only API in Mbed TLS 4.x / TF-PSA-Crypto 1.x).
// ECDH is named by the algorithm macro PSA_ALG_ECDH (raw, or wrapped: PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, kdf)).
// The curve is split in two: the family macro inside PSA_KEY_TYPE_ECC_KEY_PAIR(...) / PSA_KEY_TYPE_ECC_PUBLIC_KEY(...)
// and the bit size from psa_set_key_bits: SECP_R1 + 256/384/521 = P-256/P-384/P-521; SECP_K1 + 256 = secp256k1;
// BRAINPOOL_P_R1 + 256/384/512 = brainpoolP*r1; MONTGOMERY + 255 = X25519 (255, not 256), MONTGOMERY + 448 = X448.
// Under the Go/.NET scope a non-Edwards PSA_KEY_TYPE_ECC_KEY_PAIR / _PUBLIC_KEY is EC on its own too (ECDSA and bare EC
// keygen are EC, see ecdsa_mbedtls_psa.cpp); in the functions below it is the same usage as PSA_ALG_ECDH, not a second one.
// Expected EncryptionAlgorithm usages:
//   EC | psa_ecdh_p256_raw         | psa_raw_key_agreement PSA_ALG_ECDH (+ psa_set_key_algorithm PSA_ALG_ECDH) | Curve=SECP_R1/256 (-> P-256)
//   EC | psa_x25519_hkdf           | PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(...)) + psa_key_derivation_key_agreement | Curve=MONTGOMERY/255 (-> X25519)
//   EC | psa_x448_key              | psa_set_key_algorithm PSA_ALG_ECDH                  | Curve=MONTGOMERY/448 (-> X448)
//   EC | psa_k1_import             | psa_set_key_algorithm PSA_ALG_ECDH + psa_import_key | Curve=SECP_K1/256 (-> secp256k1)
//   EC | psa_key_agreement_v13     | psa_key_agreement PSA_ALG_ECDH (TF-PSA-Crypto 1.x / PSA API 1.3 only) | Curve=BRAINPOOL_P_R1/384 (-> brainpoolP384r1)
//   EC | kEcdhHkdfSha256           | constexpr psa_algorithm_t = PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, ...) | Curve not visible
// Expected NOT detected:
//   psa_generate_key / psa_export_public_key / psa_destroy_key | key-type agnostic
//   PSA_ALG_HKDF(PSA_ALG_SHA_256)                               | KDF part

#include <psa/crypto.h>

#include <cstdint>
#include <vector>

std::vector<uint8_t> psa_ecdh_p256_raw(const uint8_t* peer, size_t peer_len) {
    psa_crypto_init();
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    mbedtls_svc_key_id_t key = 0;
    psa_generate_key(&attributes, &key);
    std::vector<uint8_t> secret(32);
    size_t secret_len = 0;
    psa_raw_key_agreement(PSA_ALG_ECDH, key, peer, peer_len, secret.data(), secret.size(), &secret_len);
    psa_destroy_key(key);
    return secret;
}

std::vector<uint8_t> psa_x25519_hkdf(const uint8_t* peer, size_t peer_len) {
    const psa_algorithm_t alg = PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, alg);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attributes, 255);
    mbedtls_svc_key_id_t key = 0;
    psa_generate_key(&attributes, &key);

    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_setup(&op, alg);
    psa_key_derivation_key_agreement(&op, PSA_KEY_DERIVATION_INPUT_SECRET, key, peer, peer_len);
    std::vector<uint8_t> out(32);
    psa_key_derivation_output_bytes(&op, out.data(), out.size());
    psa_key_derivation_abort(&op);
    psa_destroy_key(key);
    return out;
}

mbedtls_svc_key_id_t psa_x448_key() {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attributes, 448);
    mbedtls_svc_key_id_t key = 0;
    psa_generate_key(&attributes, &key);
    return key;
}

mbedtls_svc_key_id_t psa_k1_import(const uint8_t priv[32]) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_K1));
    psa_set_key_bits(&attributes, 256);
    mbedtls_svc_key_id_t key = 0;
    psa_import_key(&attributes, priv, 32, &key);
    return key;
}

#if defined(TF_PSA_CRYPTO_VERSION_MAJOR)
mbedtls_svc_key_id_t psa_key_agreement_v13(mbedtls_svc_key_id_t own, const uint8_t* peer, size_t peer_len) {
    psa_key_attributes_t shared_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&shared_attributes, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&shared_attributes, PSA_ALG_HKDF(PSA_ALG_SHA_384));
    psa_set_key_type(&shared_attributes, PSA_KEY_TYPE_DERIVE);
    psa_key_attributes_t own_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&own_attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_BRAINPOOL_P_R1));
    psa_set_key_bits(&own_attributes, 384);
    mbedtls_svc_key_id_t shared = 0;
    psa_key_agreement(own, peer, peer_len, PSA_ALG_ECDH, &shared_attributes, &shared);
    return shared;
}
#endif

inline constexpr psa_algorithm_t kEcdhHkdfSha256 = PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256));
