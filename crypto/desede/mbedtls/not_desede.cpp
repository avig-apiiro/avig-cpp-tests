// False-positive traps for DESede in Mbed TLS code. Single DES lives in the same header (<mbedtls/des.h>) and the
// same enums, so neither the include nor a "DES" prefix may be the signal: "mbedtls_des_" is NOT a prefix of
// "mbedtls_des3_", but "MBEDTLS_CIPHER_DES_" IS a prefix of "MBEDTLS_CIPHER_DES_EDE3_CBC" - match exact identifiers.
// Expected EncryptionAlgorithm usages:
//   DES (not DESede) | single_des_lowlevel | mbedtls_des_setkey_enc, mbedtls_des_crypt_cbc  | single DES
//   DES (not DESede) | single_des_cipher   | MBEDTLS_CIPHER_DES_CBC, "DES-ECB", MBEDTLS_CIPHER_ID_DES | single DES
//   DES (not DESede) | psa_single_des      | PSA_KEY_TYPE_DES with psa_set_key_bits(..., 64) | single DES (same key type as 3DES)
// Expected NOT detected (as DESede):
//   mbedtls_des_key_set_parity / mbedtls_des_key_check_key_parity / mbedtls_des_key_check_weak | shared key helpers
//   #if defined(MBEDTLS_DES_C)                       | build configuration check, not a use
//   mbedtls_cipher_get_name(...) compared to "DES-EDE3-CBC" | name comparison, not a use
//   MBEDTLS_CIPHER_AES_128_CBC                       | different algorithm

#include <mbedtls/cipher.h>
#include <mbedtls/des.h>
#include <psa/crypto.h>

#include <cstring>

int single_des_lowlevel(const unsigned char key[8], unsigned char iv[8], const unsigned char *in, unsigned char *out,
                        size_t len)
{
    mbedtls_des_context ctx;
    mbedtls_des_init(&ctx);
    mbedtls_des_setkey_enc(&ctx, key);
    int rc = mbedtls_des_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, len, iv, in, out);
    mbedtls_des_free(&ctx);
    return rc;
}

void single_des_cipher(const mbedtls_cipher_info_t **out)
{
    out[0] = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_CBC);
    out[1] = mbedtls_cipher_info_from_string("DES-ECB");
    out[2] = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_DES, 64, MBEDTLS_MODE_CBC);
}

psa_status_t psa_single_des(const uint8_t key[8], psa_key_id_t *id)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_DES);
    psa_set_key_bits(&attr, 64);
    psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);
    return psa_import_key(&attr, key, 8, id);
}

int key_helpers(unsigned char key[8])
{
    mbedtls_des_key_set_parity(key);
    return mbedtls_des_key_check_key_parity(key) | mbedtls_des_key_check_weak(key);
}

bool des_available()
{
#if defined(MBEDTLS_DES_C)
    return true;
#else
    return false;
#endif
}

bool is_triple_des(const mbedtls_cipher_context_t *ctx)
{
    const char *name = mbedtls_cipher_get_name(ctx);
    return name != nullptr && std::strcmp(name, "DES-EDE3-CBC") == 0;
}

const mbedtls_cipher_info_t *unrelated()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_CBC);
}
