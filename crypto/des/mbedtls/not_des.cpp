// Expected EncryptionAlgorithm usages:
//   (none for DES)
// Expected NOT detected:
//   mbedtls_des3_context / mbedtls_des3_init / mbedtls_des3_set2key_enc / mbedtls_des3_set3key_enc / mbedtls_des3_crypt_cbc / mbedtls_des3_crypt_ecb | 3DES (DESede label); "mbedtls_des" is a prefix of "mbedtls_des3"
//   MBEDTLS_CIPHER_DES_EDE_CBC / MBEDTLS_CIPHER_DES_EDE3_ECB | 3DES; "MBEDTLS_CIPHER_DES_" is a prefix
//   mbedtls_cipher_info_from_string("DES-EDE3-CBC")         | 3DES string
//   mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_DES, 128, ...) | MBEDTLS_CIPHER_ID_DES with 128 bits is 2-key 3DES (DES-EDE)
//   MBEDTLS_CIPHER_ID_3DES                                   | 3DES
//   mbedtls_des_key_set_parity (on 3DES key parts)           | shared key helper
//   psa_set_key_type(&attr, PSA_KEY_TYPE_DES) with 192 bits  | PSA 3DES key

#include <mbedtls/cipher.h>
#include <mbedtls/des.h>
#include <psa/crypto.h>

#include <cstddef>

int triple_des_legacy(const unsigned char key[24], unsigned char iv[8], const unsigned char *in, unsigned char *out,
                      size_t len)
{
    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    unsigned char k[24];
    for (int i = 0; i < 24; ++i) {
        k[i] = key[i];
    }
    for (int part = 0; part < 3; ++part) {
        mbedtls_des_key_set_parity(k + 8 * part);
    }
    mbedtls_des3_set3key_enc(&ctx, k);
    mbedtls_des3_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, len, iv, in, out);
    mbedtls_des3_set2key_enc(&ctx, k);
    unsigned char block[8] = {0};
    mbedtls_des3_crypt_ecb(&ctx, block, block);
    mbedtls_des3_free(&ctx);
    return 0;
}

void triple_des_cipher_api()
{
    const mbedtls_cipher_info_t *a = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE_CBC);
    const mbedtls_cipher_info_t *b = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_ECB);
    const mbedtls_cipher_info_t *c = mbedtls_cipher_info_from_string("DES-EDE3-CBC");
    const mbedtls_cipher_info_t *d = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_DES, 128, MBEDTLS_MODE_CBC);
    const mbedtls_cipher_info_t *e = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_3DES, 192, MBEDTLS_MODE_ECB);
    (void)a;
    (void)b;
    (void)c;
    (void)d;
    (void)e;
}

psa_status_t psa_triple_des_key(const uint8_t key[24], mbedtls_svc_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_DES);
    psa_set_key_bits(&attr, 192);
    psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);
    return psa_import_key(&attr, key, 24, id);
}
