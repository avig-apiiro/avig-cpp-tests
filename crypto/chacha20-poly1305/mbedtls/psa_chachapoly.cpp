// PSA Crypto API: Mbed TLS 3.x (psa/crypto.h) and Mbed TLS 4.x / TF-PSA-Crypto, where it is the only public API.
//
// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | ImportChaChaPolyKey | psa_set_key_algorithm(_, PSA_ALG_CHACHA20_POLY1305)       | KeyLength=256 (with PSA_KEY_TYPE_CHACHA20, 256 bits)
//   ChaCha20-Poly1305 | SealOneShot         | psa_aead_encrypt(_, PSA_ALG_CHACHA20_POLY1305, ...)        | KeyLength=256
//   ChaCha20-Poly1305 | OpenOneShot         | psa_aead_decrypt(_, kAlg, ...) (kAlg = PSA_ALG_CHACHA20_POLY1305) | KeyLength=256 (needs constant resolution)
//   ChaCha20-Poly1305 | SealMultipart       | psa_aead_encrypt_setup(_, _, PSA_ALG_CHACHA20_POLY1305)    | KeyLength=256
//   ChaCha20-Poly1305 | ShortTag            | PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CHACHA20_POLY1305, 12) | KeyLength=256 TagLength=96
// Expected NOT detected:
//   PSA_KEY_TYPE_CHACHA20 alone           | key type shared with the plain ChaCha20 stream cipher (PSA_ALG_STREAM_CIPHER)
//   psa_crypto_init / psa_destroy_key     | generic
// Detection rule: the macro PSA_ALG_CHACHA20_POLY1305 appearing as an argument is the signal, whatever PSA function
// receives it.

#include <psa/crypto.h>

#include <vector>

namespace {

constexpr psa_algorithm_t kAlg = PSA_ALG_CHACHA20_POLY1305;

}  // namespace

psa_status_t ImportChaChaPolyKey(const uint8_t key[32], psa_key_id_t* id)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_CHACHA20_POLY1305);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_CHACHA20);
    psa_set_key_bits(&attributes, 256);
    return psa_import_key(&attributes, key, 32, id);
}

psa_status_t SealOneShot(psa_key_id_t key, const uint8_t nonce[12], const std::vector<uint8_t>& plain,
                         std::vector<uint8_t>& out)
{
    size_t outLen = 0;
    out.resize(plain.size() + 16);
    return psa_aead_encrypt(key, PSA_ALG_CHACHA20_POLY1305, nonce, 12, nullptr, 0, plain.data(), plain.size(),
                            out.data(), out.size(), &outLen);
}

psa_status_t OpenOneShot(psa_key_id_t key, const uint8_t nonce[12], const std::vector<uint8_t>& sealed,
                         std::vector<uint8_t>& out)
{
    size_t outLen = 0;
    out.resize(sealed.size());
    return psa_aead_decrypt(key, kAlg, nonce, 12, nullptr, 0, sealed.data(), sealed.size(), out.data(), out.size(),
                            &outLen);
}

psa_status_t SealMultipart(psa_key_id_t key, const uint8_t nonce[12], const std::vector<uint8_t>& plain,
                           std::vector<uint8_t>& out, uint8_t tag[16])
{
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    size_t written = 0;
    size_t finished = 0;
    size_t tagLen = 0;
    out.resize(plain.size() + 16);
    psa_status_t status = psa_aead_encrypt_setup(&op, key, PSA_ALG_CHACHA20_POLY1305);
    if (status == PSA_SUCCESS) {
        status = psa_aead_set_nonce(&op, nonce, 12);
    }
    if (status == PSA_SUCCESS) {
        status = psa_aead_update(&op, plain.data(), plain.size(), out.data(), out.size(), &written);
    }
    if (status == PSA_SUCCESS) {
        status = psa_aead_finish(&op, out.data() + written, out.size() - written, &finished, tag, 16, &tagLen);
    }
    psa_aead_abort(&op);
    return status;
}

psa_status_t ShortTag(psa_key_id_t key, const uint8_t nonce[12], const std::vector<uint8_t>& plain,
                      std::vector<uint8_t>& out)
{
    size_t outLen = 0;
    out.resize(plain.size() + 12);
    return psa_aead_encrypt(key, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CHACHA20_POLY1305, 12), nonce, 12, nullptr, 0,
                            plain.data(), plain.size(), out.data(), out.size(), &outLen);
}
