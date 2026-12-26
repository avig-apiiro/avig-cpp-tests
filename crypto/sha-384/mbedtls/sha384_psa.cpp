// PSA Crypto API (Mbed TLS 3.x psa/crypto.h; the only public API in Mbed TLS 4 / TF-PSA-Crypto). SHA-384 is the
// algorithm identifier macro PSA_ALG_SHA_384 (0x0200000a). HMAC, HKDF, PBKDF2, TLS 1.2 PRF and signatures wrap it in
// function-like macros: PSA_ALG_HMAC(PSA_ALG_SHA_384), PSA_ALG_HKDF(PSA_ALG_SHA_384),
// PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_384), PSA_ALG_TLS12_PRF(PSA_ALG_SHA_384), PSA_ALG_ECDSA(PSA_ALG_SHA_384),
// PSA_ALG_RSA_PSS(PSA_ALG_SHA_384). Matching the identifier PSA_ALG_SHA_384 wherever it appears catches all of them;
// the wrapping macro gives the CryptoFunction.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | psa_sha384_oneshot           | psa_hash_compute(PSA_ALG_SHA_384, ...)             | CryptoFunction=digest
//   SHA-384 | psa_sha384_streaming         | psa_hash_setup(&op, PSA_ALG_SHA_384)               | CryptoFunction=digest
//   SHA-384 | psa_hmac_sha384              | PSA_ALG_HMAC(PSA_ALG_SHA_384) (key policy + psa_mac_compute) | CryptoFunction=mac
//   SHA-384 | psa_hkdf_sha384              | psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_384)) | CryptoFunction unset (KDF)
//   SHA-384 | psa_pbkdf2_hmac_sha384       | PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_384)               | CryptoFunction unset (KDF)
//   SHA-384 | psa_tls12_prf_sha384         | PSA_ALG_TLS12_PRF(PSA_ALG_SHA_384)                 | CryptoFunction unset (KDF)
//   SHA-384 | psa_ecdsa_sha384_sign        | psa_sign_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_384), ...) | CryptoFunction=digest (EC label from PSA_ALG_ECDSA)
//   SHA-384 | psa_rsa_pss_sha384_policy    | PSA_ALG_RSA_PSS(PSA_ALG_SHA_384) in a key policy   | CryptoFunction=digest (RSA label from PSA_ALG_RSA_PSS)
// Expected NOT detected:
//   psa_hash_update / psa_hash_finish / psa_mac_compute plumbing | the algorithm argument decides
//   PSA_KEY_TYPE_HMAC / PSA_KEY_USAGE_SIGN_MESSAGE               | key type / usage flags

#include <psa/crypto.h>

#include <string>
#include <vector>

std::vector<uint8_t> psa_sha384_oneshot(const std::string &data)
{
    std::vector<uint8_t> out(PSA_HASH_LENGTH(PSA_ALG_SHA_384));
    size_t len = 0;
    psa_hash_compute(PSA_ALG_SHA_384, reinterpret_cast<const uint8_t *>(data.data()), data.size(), out.data(),
                     out.size(), &len);
    return out;
}

std::vector<uint8_t> psa_sha384_streaming(const std::vector<std::string> &chunks)
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    psa_hash_setup(&op, PSA_ALG_SHA_384);
    for (const auto &chunk : chunks) {
        psa_hash_update(&op, reinterpret_cast<const uint8_t *>(chunk.data()), chunk.size());
    }
    std::vector<uint8_t> out(48);
    size_t len = 0;
    psa_hash_finish(&op, out.data(), out.size(), &len);
    return out;
}

std::vector<uint8_t> psa_hmac_sha384(const std::vector<uint8_t> &key_bytes, const std::string &msg)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_384));
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    psa_import_key(&attributes, key_bytes.data(), key_bytes.size(), &key);
    std::vector<uint8_t> mac(48);
    size_t len = 0;
    psa_mac_compute(key, PSA_ALG_HMAC(PSA_ALG_SHA_384), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
                    mac.data(), mac.size(), &len);
    psa_destroy_key(key);
    return mac;
}

std::vector<uint8_t> psa_hkdf_sha384(const std::vector<uint8_t> &secret, const std::vector<uint8_t> &salt)
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_384));
    psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt.data(), salt.size());
    psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, secret.data(), secret.size());
    psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, nullptr, 0);
    std::vector<uint8_t> out(48);
    psa_key_derivation_output_bytes(&op, out.data(), out.size());
    psa_key_derivation_abort(&op);
    return out;
}

psa_status_t psa_pbkdf2_hmac_sha384(psa_key_derivation_operation_t *op)
{
    return psa_key_derivation_setup(op, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_384));
}

psa_status_t psa_tls12_prf_sha384(psa_key_derivation_operation_t *op)
{
    return psa_key_derivation_setup(op, PSA_ALG_TLS12_PRF(PSA_ALG_SHA_384));
}

std::vector<uint8_t> psa_ecdsa_sha384_sign(mbedtls_svc_key_id_t key, const std::string &msg)
{
    std::vector<uint8_t> sig(PSA_SIGNATURE_MAX_SIZE);
    size_t len = 0;
    psa_sign_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_384), reinterpret_cast<const uint8_t *>(msg.data()), msg.size(),
                     sig.data(), sig.size(), &len);
    sig.resize(len);
    return sig;
}

void psa_rsa_pss_sha384_policy(psa_key_attributes_t *attributes)
{
    psa_set_key_algorithm(attributes, PSA_ALG_RSA_PSS(PSA_ALG_SHA_384));
}
