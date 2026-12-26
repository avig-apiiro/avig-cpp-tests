// False-positive traps for Blowfish detection in Mbed TLS 2.x code.
// Expected EncryptionAlgorithm usages:
//   (none for Blowfish in this file)
// Expected NOT detected:
//   mbedtls_xtea_setup / mbedtls_xtea_crypt_cbc | XTEA - another 64-bit legacy cipher removed in 3.0
//   MBEDTLS_CIPHER_DES_EDE3_CBC / MBEDTLS_CIPHER_ID_CAMELLIA | other ciphers through the generic API
//   mbedtls_cipher_info_from_string("blowfish-cbc") | wrong case: mbedtls uses strcmp, returns NULL, no Blowfish is used
//   mbedtls_cipher_info_from_string("CAMELLIA-128-CBC") | other cipher by name

#include <mbedtls/cipher.h>
#include <mbedtls/xtea.h>

const mbedtls_cipher_info_t *other_by_type()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_DES_EDE3_CBC);
}

const mbedtls_cipher_info_t *other_by_values()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CAMELLIA, 128, MBEDTLS_MODE_CBC);
}

const mbedtls_cipher_info_t *wrong_case()
{
    return mbedtls_cipher_info_from_string("blowfish-cbc");
}

const mbedtls_cipher_info_t *other_by_name()
{
    return mbedtls_cipher_info_from_string("CAMELLIA-128-CBC");
}

int xtea(const unsigned char key[16], unsigned char iv[8], const unsigned char *in, unsigned char *out, size_t len)
{
    mbedtls_xtea_context ctx;
    mbedtls_xtea_init(&ctx);
    mbedtls_xtea_setup(&ctx, key);
    int rc = mbedtls_xtea_crypt_cbc(&ctx, MBEDTLS_XTEA_ENCRYPT, len, iv, in, out);
    mbedtls_xtea_free(&ctx);
    return rc;
}
