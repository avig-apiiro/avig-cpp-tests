// Botan FFI (C API, botan/ffi.h), same case-sensitive names as the C++ factories.
//
// Expected EncryptionAlgorithm usages:
//   DES | ffi_block_cipher             | botan_block_cipher_init(&bc, "DES")                          | KeyLength=56
//   DES | ffi_cipher_mode              | botan_cipher_init(&c, "DES/CBC/PKCS7", BOTAN_CIPHER_INIT_FLAG_ENCRYPT) | KeyLength=56 Mode=CBC Padding=PKCS7
// Expected NOT detected:
//   botan_block_cipher_init(&bc, "TripleDES") | 3DES (DESede label)

#include <botan/ffi.h>

#include <cstdint>

int ffi_block_cipher(const uint8_t key[8], uint8_t block[8])
{
    botan_block_cipher_t bc = nullptr;
    botan_block_cipher_init(&bc, "DES");
    botan_block_cipher_set_key(bc, key, 8);
    botan_block_cipher_encrypt_blocks(bc, block, block, 1);
    return botan_block_cipher_destroy(bc);
}

int ffi_cipher_mode(const uint8_t key[8], const uint8_t iv[8])
{
    botan_cipher_t c = nullptr;
    botan_cipher_init(&c, "DES/CBC/PKCS7", BOTAN_CIPHER_INIT_FLAG_ENCRYPT);
    botan_cipher_set_key(c, key, 8);
    botan_cipher_start(c, iv, 8);
    return botan_cipher_destroy(c);
}

int ffi_triple_des()
{
    botan_block_cipher_t bc = nullptr;
    botan_block_cipher_init(&bc, "TripleDES");
    return botan_block_cipher_destroy(bc);
}
