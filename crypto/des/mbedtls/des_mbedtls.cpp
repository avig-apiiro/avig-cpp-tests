// Mbed TLS 2.x / 3.x (3.6 LTS). DES (and 3DES) were removed in Mbed TLS 4.0 / TF-PSA-Crypto 1.0: mbedtls/des.h no
// longer exists there, so everything below is 2.x/3.x-only code.
//
// Expected EncryptionAlgorithm usages:
//   DES | legacy_ecb                   | mbedtls_des_context / mbedtls_des_crypt_ecb                  | KeyLength=56 Mode=ECB
//   DES | legacy_ecb                   | mbedtls_des_setkey_enc                                       | KeyLength=56
//   DES | legacy_cbc_decrypt           | mbedtls_des_setkey_dec                                       | KeyLength=56
//   DES | legacy_cbc_decrypt           | mbedtls_des_crypt_cbc                                        | KeyLength=56 Mode=CBC
//   DES | LegacyDes (RAII class)       | mbedtls_des_init / mbedtls_des_context member / mbedtls_des_crypt_ecb | KeyLength=56 Mode=ECB
//   DES | cipher_by_type               | MBEDTLS_CIPHER_DES_CBC (argument of mbedtls_cipher_info_from_type) | KeyLength=56 Mode=CBC
//   DES | cipher_by_type               | MBEDTLS_CIPHER_DES_ECB                                       | KeyLength=56 Mode=ECB
//   DES | cipher_by_string             | mbedtls_cipher_info_from_string("DES-CBC")                   | KeyLength=56 Mode=CBC
//   DES | cipher_by_values             | mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_DES, 64, ...) | KeyLength=56 Mode=CBC (needs key bits = 64; see RESEARCH.md)
//   DES | cipher_by_values             | MBEDTLS_KEY_LENGTH_DES                                       | KeyLength=56 (weak signal alone)
// Expected NOT detected:
//   mbedtls_des_key_set_parity / mbedtls_des_key_check_weak / mbedtls_des_key_check_key_parity | single-key helpers, also called on 3DES key parts
//   MBEDTLS_DES_KEY_SIZE / MBEDTLS_DES_ENCRYPT    | shared with 3DES
//   mbedtls_cipher_setup / mbedtls_cipher_crypt   | generic plumbing
//   psa_set_key_type(&attr, PSA_KEY_TYPE_DES) with psa_set_key_bits(&attr, 64) | PSA_KEY_TYPE_DES is shared by DES and 3DES; bits are set in a separate call (judgement, see RESEARCH.md)

#include <mbedtls/cipher.h>
#include <mbedtls/des.h>
#include <psa/crypto.h>

#include <cstddef>
#include <cstdint>

int legacy_ecb(const unsigned char key[MBEDTLS_DES_KEY_SIZE], const unsigned char in[8], unsigned char out[8])
{
    mbedtls_des_context ctx;
    mbedtls_des_init(&ctx);
    unsigned char k[MBEDTLS_DES_KEY_SIZE];
    for (int i = 0; i < MBEDTLS_DES_KEY_SIZE; ++i) {
        k[i] = key[i];
    }
    mbedtls_des_key_set_parity(k);
    mbedtls_des_setkey_enc(&ctx, k);
    int ret = mbedtls_des_crypt_ecb(&ctx, in, out);
    mbedtls_des_free(&ctx);
    return ret;
}

int legacy_cbc_decrypt(const unsigned char key[8], unsigned char iv[8], const unsigned char *in, unsigned char *out,
                       size_t len)
{
    mbedtls_des_context ctx;
    mbedtls_des_init(&ctx);
    mbedtls_des_setkey_dec(&ctx, key);
    int ret = mbedtls_des_crypt_cbc(&ctx, MBEDTLS_DES_DECRYPT, len, iv, in, out);
    mbedtls_des_free(&ctx);
    return ret;
}

class LegacyDes
{
public:
    explicit LegacyDes(const unsigned char key[8])
    {
        mbedtls_des_init(&ctx_);
        mbedtls_des_setkey_enc(&ctx_, key);
    }

    ~LegacyDes()
    {
        mbedtls_des_free(&ctx_);
    }

    LegacyDes(const LegacyDes &) = delete;
    LegacyDes &operator=(const LegacyDes &) = delete;

    int EncryptBlock(const unsigned char in[8], unsigned char out[8])
    {
        return mbedtls_des_crypt_ecb(&ctx_, in, out);
    }

private:
    mbedtls_des_context ctx_;
};

int cipher_by_type(const unsigned char key[8], const unsigned char iv[8], const unsigned char *in, size_t in_len,
                   unsigned char *out, size_t *out_len)
{
    const mbedtls_cipher_info_t *cbc = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_CBC);
    const mbedtls_cipher_info_t *ecb = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_ECB);
    (void)ecb;
    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    mbedtls_cipher_setup(&ctx, cbc);
    mbedtls_cipher_setkey(&ctx, key, MBEDTLS_KEY_LENGTH_DES, MBEDTLS_ENCRYPT);
    int ret = mbedtls_cipher_crypt(&ctx, iv, 8, in, in_len, out, out_len);
    mbedtls_cipher_free(&ctx);
    return ret;
}

const mbedtls_cipher_info_t *cipher_by_string()
{
    return mbedtls_cipher_info_from_string("DES-CBC");
}

const mbedtls_cipher_info_t *cipher_by_values()
{
    const mbedtls_cipher_info_t *a = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_DES, 64, MBEDTLS_MODE_CBC);
    const mbedtls_cipher_info_t *b =
        mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_DES, MBEDTLS_KEY_LENGTH_DES, MBEDTLS_MODE_ECB);
    return a != nullptr ? a : b;
}

psa_status_t psa_single_des_key(const uint8_t key[8], mbedtls_svc_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_DES);
    psa_set_key_bits(&attr, 64);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);
    return psa_import_key(&attr, key, 8, id);
}
