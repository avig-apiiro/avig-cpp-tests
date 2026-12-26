// Mbed TLS 3.6 LTS. The legacy mbedtls_chacha20_* and mbedtls_cipher_* APIs are private/removed in Mbed TLS 4.x
// (TF-PSA-Crypto); the PSA shape in psa_stream_encrypt works in both 3.6 and 4.x.
// Expected EncryptionAlgorithm usages:
//   ChaCha20 | ctx_api                  | mbedtls_chacha20_init / _setkey / _starts / _update | KeyLength=256
//   ChaCha20 | one_shot                 | mbedtls_chacha20_crypt                              | KeyLength=256
//   ChaCha20 | ChaChaCtx::ChaChaCtx     | mbedtls_chacha20_setkey (RAII wrapper)              | KeyLength=256
//   ChaCha20 | generic_by_type          | mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20) | KeyLength=256
//   ChaCha20 | generic_by_string        | mbedtls_cipher_info_from_string("CHACHA20")         | KeyLength=256
//   ChaCha20 | generic_by_values        | mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_STREAM) | KeyLength=256
//   ChaCha20 | psa_stream_encrypt       | PSA_ALG_STREAM_CIPHER (key type PSA_KEY_TYPE_CHACHA20 is shared with the AEAD) | KeyLength=256
// Expected NOT detected:
//   mbedtls_chacha20_free | teardown only (optional to match; it never appears without an init/setkey)
//   mbedtls_cipher_setup / mbedtls_cipher_update | algorithm-agnostic

#include <mbedtls/chacha20.h>
#include <mbedtls/cipher.h>
#include <psa/crypto.h>

#include <cstdint>
#include <vector>

int ctx_api(const unsigned char key[32], const unsigned char nonce[12], const std::vector<unsigned char> &in,
            std::vector<unsigned char> &out)
{
    mbedtls_chacha20_context ctx;
    mbedtls_chacha20_init(&ctx);
    mbedtls_chacha20_setkey(&ctx, key);
    mbedtls_chacha20_starts(&ctx, nonce, 0);
    out.resize(in.size());
    int rc = mbedtls_chacha20_update(&ctx, in.size(), in.data(), out.data());
    mbedtls_chacha20_free(&ctx);
    return rc;
}

int one_shot(const unsigned char key[32], const unsigned char nonce[12], const std::vector<unsigned char> &in,
             std::vector<unsigned char> &out)
{
    out.resize(in.size());
    return mbedtls_chacha20_crypt(key, nonce, 1, in.size(), in.data(), out.data());
}

class ChaChaCtx {
public:
    explicit ChaChaCtx(const unsigned char key[32])
    {
        mbedtls_chacha20_init(&ctx_);
        mbedtls_chacha20_setkey(&ctx_, key);
    }

    ~ChaChaCtx()
    {
        mbedtls_chacha20_free(&ctx_);
    }

    ChaChaCtx(const ChaChaCtx &) = delete;
    ChaChaCtx &operator=(const ChaChaCtx &) = delete;

private:
    mbedtls_chacha20_context ctx_{};
};

const mbedtls_cipher_info_t *generic_by_type()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20);
}

int generic_by_string(mbedtls_cipher_context_t *ctx, const unsigned char key[32])
{
    const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_string("CHACHA20");
    mbedtls_cipher_setup(ctx, info);
    return mbedtls_cipher_setkey(ctx, key, 256, MBEDTLS_ENCRYPT);
}

const mbedtls_cipher_info_t *generic_by_values()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_STREAM);
}

psa_status_t psa_stream_encrypt(const uint8_t key[32], const std::vector<uint8_t> &in, std::vector<uint8_t> &out)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_STREAM_CIPHER);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_CHACHA20);
    psa_set_key_bits(&attributes, 256);
    mbedtls_svc_key_id_t keyId;
    psa_import_key(&attributes, key, 32, &keyId);
    out.resize(in.size() + 12);
    size_t outLen = 0;
    psa_status_t status = psa_cipher_encrypt(keyId, PSA_ALG_STREAM_CIPHER, in.data(), in.size(), out.data(), out.size(), &outLen);
    psa_destroy_key(keyId);
    return status;
}
