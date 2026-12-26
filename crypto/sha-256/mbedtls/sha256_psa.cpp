// PSA Crypto API (psa/crypto.h) - Mbed TLS 3.x and the only public hash API in Mbed TLS 4.x / TF-PSA-Crypto 1.x.
// SHA-256 is the macro PSA_ALG_SHA_256 (0x02000009), used directly for hashing or as the argument of the
// algorithm-builder macros PSA_ALG_HMAC, PSA_ALG_HKDF, PSA_ALG_HKDF_EXTRACT, PSA_ALG_PBKDF2_HMAC, PSA_ALG_TLS12_PRF,
// PSA_ALG_RSA_PSS, PSA_ALG_RSA_PKCS1V15_SIGN, PSA_ALG_RSA_OAEP, PSA_ALG_ECDSA, PSA_ALG_DETERMINISTIC_ECDSA.
// Matching the PSA_ALG_SHA_256 token anywhere it is an argument catches every one of them.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | psa_sha256_oneshot            | psa_hash_compute(PSA_ALG_SHA_256, ...)        | CryptoFunction=digest
//   SHA-256 | psa_sha256_streaming          | psa_hash_setup(&op, PSA_ALG_SHA_256)          | CryptoFunction=digest
//   SHA-256 | psa_hmac_sha256_key           | psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256)) | CryptoFunction=mac
//   SHA-256 | psa_hmac_sha256_key           | psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), ...) | CryptoFunction=mac
//   SHA-256 | psa_hkdf_sha256               | psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256)) | CryptoFunction unset (KDF)
//   SHA-256 | psa_pbkdf2_sha256             | psa_key_derivation_setup(&op, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256)) | CryptoFunction unset (KDF)
//   SHA-256 | psa_rsa_pss_sha256_policy     | PSA_ALG_RSA_PSS(PSA_ALG_SHA_256)              | CryptoFunction=digest
//   SHA-256 | psa_ecdsa_sha256_sign         | psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), ...) | CryptoFunction=digest
//   SHA-256 | kHmacAlg (constant)           | constexpr psa_algorithm_t kHmacAlg = PSA_ALG_HMAC(PSA_ALG_SHA_256) | CryptoFunction=mac
// Expected NOT detected:
//   PSA_ALG_HMAC / PSA_ALG_HKDF / PSA_ALG_PBKDF2_HMAC / PSA_ALG_ECDSA without PSA_ALG_SHA_256 | hash is the argument
//   PSA_KEY_TYPE_HMAC, PSA_KEY_USAGE_SIGN_MESSAGE      | key type / usage flags
//   psa_hash_update / psa_hash_finish                  | plumbing

#include <psa/crypto.h>

#include <array>
#include <string>
#include <vector>

std::array<uint8_t, 32> psa_sha256_oneshot(const std::string &data)
{
    std::array<uint8_t, 32> out{};
    size_t len = 0;
    psa_hash_compute(PSA_ALG_SHA_256, reinterpret_cast<const uint8_t *>(data.data()), data.size(), out.data(),
                     out.size(), &len);
    return out;
}

std::array<uint8_t, 32> psa_sha256_streaming(const std::vector<std::string> &chunks)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    psa_hash_setup(&op, PSA_ALG_SHA_256);
    for (const auto &chunk : chunks) {
        psa_hash_update(&op, reinterpret_cast<const uint8_t *>(chunk.data()), chunk.size());
    }
    std::array<uint8_t, 32> out{};
    size_t len = 0;
    psa_hash_finish(&op, out.data(), out.size(), &len);
    return out;
}

std::array<uint8_t, 32> psa_hmac_sha256_key(const std::vector<uint8_t> &raw_key, const std::string &msg)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    psa_import_key(&attr, raw_key.data(), raw_key.size(), &key);
    std::array<uint8_t, 32> out{};
    size_t len = 0;
    psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_256), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
                    out.data(), out.size(), &len);
    psa_destroy_key(key);
    return out;
}

std::vector<uint8_t> psa_hkdf_sha256(const std::vector<uint8_t> &ikm, const std::vector<uint8_t> &salt)
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt.data(), salt.size());
    psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, ikm.data(), ikm.size());
    std::vector<uint8_t> out(32);
    psa_key_derivation_output_bytes(&op, out.data(), out.size());
    psa_key_derivation_abort(&op);
    return out;
}

std::vector<uint8_t> psa_pbkdf2_sha256(const std::string &password, const std::vector<uint8_t> &salt)
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_setup(&op, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));
    psa_key_derivation_input_integer(&op, PSA_KEY_DERIVATION_INPUT_COST, 600000);
    psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt.data(), salt.size());
    psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_PASSWORD,
                                   reinterpret_cast<const uint8_t *>(password.data()), password.size());
    std::vector<uint8_t> out(32);
    psa_key_derivation_output_bytes(&op, out.data(), out.size());
    psa_key_derivation_abort(&op);
    return out;
}

void psa_rsa_pss_sha256_policy(psa_key_attributes_t *attr)
{
    psa_set_key_algorithm(attr, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256));
}

std::vector<uint8_t> psa_ecdsa_sha256_sign(mbedtls_svc_key_id_t key, const std::array<uint8_t, 32> &hash)
{
    std::vector<uint8_t> sig(PSA_SIGNATURE_MAX_SIZE);
    size_t len = 0;
    psa_sign_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash.data(), hash.size(), sig.data(), sig.size(), &len);
    sig.resize(len);
    return sig;
}

constexpr psa_algorithm_t kHmacAlg = PSA_ALG_HMAC(PSA_ALG_SHA_256);

psa_status_t verify_tag(mbedtls_svc_key_id_t key, const std::string &msg, const std::array<uint8_t, 32> &tag)
{
    return psa_mac_verify(key, kHmacAlg, reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), tag.data(),
                          tag.size());
}
