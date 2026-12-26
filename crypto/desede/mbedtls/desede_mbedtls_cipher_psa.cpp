// Mbed TLS 2.x / 3.x generic cipher layer <mbedtls/cipher.h> and PSA <psa/crypto.h>. Removed in Mbed TLS 4.0.
// Cipher layer: 3DES is named by an ENUM (MBEDTLS_CIPHER_DES_EDE*_*, MBEDTLS_CIPHER_ID_3DES) or by a case-sensitive
// STRING ("DES-EDE3-CBC" etc., compared with strcmp). DES_EDE = 2-key (128 bits incl. parity), DES_EDE3 = 3-key (192).
// PSA: PSA_KEY_TYPE_DES covers single DES AND 3DES; only the key size (64 / 128 / 192 bits) tells them apart.
// Expected EncryptionAlgorithm usages:
//   DESede | info_by_type_3key_cbc    | mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC)  | KeyLength=168 Mode=CBC
//   DESede | info_by_type_2key_ecb    | mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE_ECB)   | KeyLength=112 Mode=ECB
//   DESede | info_by_type_variants    | MBEDTLS_CIPHER_DES_EDE3_ECB                                 | KeyLength=168 Mode=ECB
//   DESede | info_by_type_variants    | MBEDTLS_CIPHER_DES_EDE_CBC                                  | KeyLength=112 Mode=CBC
//   DESede | info_by_string           | mbedtls_cipher_info_from_string("DES-EDE3-CBC")             | KeyLength=168 Mode=CBC
//   DESede | info_by_string_2key      | mbedtls_cipher_info_from_string("DES-EDE-ECB")              | KeyLength=112 Mode=ECB
//   DESede | info_by_values           | mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_3DES, 192, MBEDTLS_MODE_CBC) | KeyLength=168 Mode=CBC
//   DESede | info_by_values_2key      | mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_3DES, 128, MBEDTLS_MODE_ECB) | KeyLength=112 Mode=ECB
//   DESede | cipher_encrypt_3des      | MBEDTLS_CIPHER_DES_EDE3_CBC (+ MBEDTLS_KEY_LENGTH_DES_EDE3 in mbedtls_cipher_setkey) | KeyLength=168 Mode=CBC
//   DESede | psa_import_3des          | PSA_KEY_TYPE_DES with psa_set_key_bits(..., 192) (stretch: needs the bits from another statement) | KeyLength=168 Mode=CBC
//   DESede | psa_import_2des          | PSA_KEY_TYPE_DES with a 16-byte key passed to psa_import_key (stretch) | KeyLength=112 Mode=ECB
// Expected NOT detected:
//   mbedtls_cipher_setup / mbedtls_cipher_set_iv / mbedtls_cipher_update / mbedtls_cipher_finish | generic plumbing
//   psa_cipher_encrypt / PSA_ALG_CBC_NO_PADDING / PSA_ALG_ECB_NO_PADDING                         | algorithm-agnostic mode identifiers

#include <mbedtls/cipher.h>
#include <psa/crypto.h>

#include <cstddef>

const mbedtls_cipher_info_t *info_by_type_3key_cbc()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC);
}

const mbedtls_cipher_info_t *info_by_type_2key_ecb()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE_ECB);
}

const mbedtls_cipher_info_t *info_by_type_variants(bool three_key)
{
    mbedtls_cipher_type_t type = three_key ? MBEDTLS_CIPHER_DES_EDE3_ECB : MBEDTLS_CIPHER_DES_EDE_CBC;
    return mbedtls_cipher_info_from_type(type);
}

const mbedtls_cipher_info_t *info_by_string()
{
    return mbedtls_cipher_info_from_string("DES-EDE3-CBC");
}

const mbedtls_cipher_info_t *info_by_string_2key()
{
    return mbedtls_cipher_info_from_string("DES-EDE-ECB");
}

const mbedtls_cipher_info_t *info_by_values()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_3DES, 192, MBEDTLS_MODE_CBC);
}

const mbedtls_cipher_info_t *info_by_values_2key()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_3DES, 128, MBEDTLS_MODE_ECB);
}

int cipher_encrypt_3des(const unsigned char key[24], const unsigned char iv[8], const unsigned char *in, size_t len,
                        unsigned char *out, size_t *out_len)
{
    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    int rc = mbedtls_cipher_setup(&ctx, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC));
    if (rc == 0) {
        rc = mbedtls_cipher_setkey(&ctx, key, MBEDTLS_KEY_LENGTH_DES_EDE3, MBEDTLS_ENCRYPT);
    }
    if (rc == 0) {
        rc = mbedtls_cipher_crypt(&ctx, iv, 8, in, len, out, out_len);
    }
    mbedtls_cipher_free(&ctx);
    return rc;
}

psa_status_t psa_import_3des(const uint8_t key[24], psa_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_DES);
    psa_set_key_bits(&attr, 192);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);
    return psa_import_key(&attr, key, 24, id);
}

psa_status_t psa_import_2des(const uint8_t key[16], psa_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_DES);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
    return psa_import_key(&attr, key, 16, id);
}
