// PSA Crypto API (psa/crypto.h) - Mbed TLS 3.6 and the only public RSA API in Mbed TLS 4.x / TF-PSA-Crypto 1.x.
// psa_* functions are algorithm-agnostic; RSA is named only by macro arguments:
//   key types  PSA_KEY_TYPE_RSA_KEY_PAIR, PSA_KEY_TYPE_RSA_PUBLIC_KEY (psa_set_key_type arg 2)
//   algorithms PSA_ALG_RSA_OAEP(<hash>), PSA_ALG_RSA_PKCS1V15_CRYPT, PSA_ALG_RSA_PKCS1V15_SIGN(<hash>),
//              PSA_ALG_RSA_PKCS1V15_SIGN_RAW, PSA_ALG_RSA_PSS(<hash>), PSA_ALG_RSA_PSS_ANY_SALT(<hash>)
//              (psa_set_key_algorithm arg 2, psa_asymmetric_encrypt/decrypt arg 2, psa_sign_*/psa_verify_* arg 2)
//   hash       PSA_ALG_SHA_256 / _384 / _512 / PSA_ALG_SHA3_256 ... inside the macro, PSA_ALG_ANY_HASH for policies
// KeyLength: psa_set_key_bits(&attr, bits) arg 2.
// Expected EncryptionAlgorithm usages:
//   RSA | psa_gen_oaep             | psa_set_key_type arg 2 PSA_KEY_TYPE_RSA_KEY_PAIR    | CryptoFunction=keygen KeyLength=3072 (psa_set_key_bits arg 2)
//   RSA | psa_gen_oaep             | psa_set_key_algorithm arg 2 PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256) | Padding=OAEPWithSHA-256AndMGF1Padding (key policy)
//   RSA | psa_encrypt_oaep         | psa_asymmetric_encrypt arg 2 PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256) | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding
//   RSA | psa_decrypt_pkcs1        | psa_asymmetric_decrypt arg 2 PSA_ALG_RSA_PKCS1V15_CRYPT | CryptoFunction=decrypt Padding=PKCS1Padding
//   RSA | psa_import_public        | psa_set_key_type arg 2 PSA_KEY_TYPE_RSA_PUBLIC_KEY  | key load (psa_import_key)
// Expected DigitalSignature usages:
//   RSA | psa_sign_pss             | psa_sign_hash arg 2 PSA_ALG_RSA_PSS(PSA_ALG_SHA_256) | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | psa_verify_pss_any_salt  | psa_verify_hash arg 2 PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_384) | CryptoFunction=verify Padding=PSS SignatureSpec=SHA384withRSA/PSS
//   RSA | psa_sign_message_pkcs1   | psa_sign_message arg 2 PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_512) | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA512withRSA
//   RSA | psa_sign_raw             | psa_sign_hash arg 2 PSA_ALG_RSA_PKCS1V15_SIGN_RAW   | CryptoFunction=sign Padding=PKCS1Padding (no DigestInfo)
//   RSA | psa_alg_constant         | constexpr kSigAlg = PSA_ALG_RSA_PSS(PSA_ALG_SHA_256) | Padding=PSS (macro in a constant, used later)
// Expected NOT detected:
//   psa_crypto_init / psa_generate_key / psa_import_key / psa_destroy_key alone | algorithm-agnostic
//   PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1) / PSA_ALG_ECDSA(PSA_ALG_SHA_256) (see not_rsa.cpp) | ECC

#include <psa/crypto.h>

#include <cstdint>
#include <vector>

using Bytes = std::vector<uint8_t>;

mbedtls_svc_key_id_t psa_gen_oaep()
{
    psa_crypto_init();
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_RSA_KEY_PAIR);
    psa_set_key_bits(&attr, 3072);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256));
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    psa_generate_key(&attr, &key);
    psa_reset_key_attributes(&attr);
    return key;
}

Bytes psa_encrypt_oaep(mbedtls_svc_key_id_t key, const Bytes& in)
{
    Bytes out(PSA_ASYMMETRIC_ENCRYPT_OUTPUT_MAX_SIZE);
    size_t olen = 0;
    psa_asymmetric_encrypt(key, PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256), in.data(), in.size(), nullptr, 0, out.data(), out.size(), &olen);
    out.resize(olen);
    return out;
}

Bytes psa_decrypt_pkcs1(mbedtls_svc_key_id_t key, const Bytes& in)
{
    Bytes out(PSA_ASYMMETRIC_DECRYPT_OUTPUT_MAX_SIZE);
    size_t olen = 0;
    psa_asymmetric_decrypt(key, PSA_ALG_RSA_PKCS1V15_CRYPT, in.data(), in.size(), nullptr, 0, out.data(), out.size(), &olen);
    out.resize(olen);
    return out;
}

mbedtls_svc_key_id_t psa_import_public(const Bytes& der)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_RSA_PUBLIC_KEY);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_ANY_HASH));
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    psa_import_key(&attr, der.data(), der.size(), &key);
    return key;
}

Bytes psa_sign_pss(mbedtls_svc_key_id_t key, const Bytes& hash)
{
    Bytes sig(PSA_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    psa_sign_hash(key, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), hash.data(), hash.size(), sig.data(), sig.size(), &sig_len);
    sig.resize(sig_len);
    return sig;
}

bool psa_verify_pss_any_salt(mbedtls_svc_key_id_t key, const Bytes& hash, const Bytes& sig)
{
    return psa_verify_hash(key, PSA_ALG_RSA_PSS_ANY_SALT(PSA_ALG_SHA_384), hash.data(), hash.size(), sig.data(),
                           sig.size()) == PSA_SUCCESS;
}

Bytes psa_sign_message_pkcs1(mbedtls_svc_key_id_t key, const Bytes& msg)
{
    Bytes sig(PSA_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    psa_sign_message(key, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_512), msg.data(), msg.size(), sig.data(), sig.size(), &sig_len);
    sig.resize(sig_len);
    return sig;
}

Bytes psa_sign_raw(mbedtls_svc_key_id_t key, const Bytes& digest_info)
{
    Bytes sig(PSA_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    psa_sign_hash(key, PSA_ALG_RSA_PKCS1V15_SIGN_RAW, digest_info.data(), digest_info.size(), sig.data(), sig.size(), &sig_len);
    sig.resize(sig_len);
    return sig;
}

namespace app
{
constexpr psa_algorithm_t kSigAlg = PSA_ALG_RSA_PSS(PSA_ALG_SHA_256);

Bytes psa_alg_constant(mbedtls_svc_key_id_t key, const Bytes& hash)
{
    Bytes sig(PSA_SIGNATURE_MAX_SIZE);
    size_t sig_len = 0;
    psa_sign_hash(key, kSigAlg, hash.data(), hash.size(), sig.data(), sig.size(), &sig_len);
    sig.resize(sig_len);
    return sig;
}
} // namespace app
