// Botan C FFI <botan/ffi.h> (Botan 2.0+ and 3.x), called from C++. Same string specs as the C++ factories.
// Expected EncryptionAlgorithm usages:
//   DESede | ffi_cipher_cbc   | botan_cipher_init(&c, "TripleDES/CBC/PKCS7", BOTAN_CIPHER_INIT_FLAG_ENCRYPT) | Mode=CBC Padding=PKCS7
//   DESede | ffi_cipher_cfb   | botan_cipher_init(&c, "3DES/CFB", BOTAN_CIPHER_INIT_FLAG_DECRYPT)             | Mode=CFB
//   DESede | ffi_block        | botan_block_cipher_init(&bc, "DES-EDE")                                       |
//   DESede | ffi_cmac         | botan_mac_init(&m, "CMAC(TripleDES)", 0)                                      | CryptoFunction=mac
// Expected NOT detected:
//   botan_cipher_destroy / botan_cipher_set_key / botan_cipher_start | generic plumbing

#include <botan/ffi.h>

#include <cstddef>
#include <cstdint>

int ffi_cipher_cbc(const uint8_t key[24], const uint8_t iv[8])
{
    botan_cipher_t c = nullptr;
    int rc = botan_cipher_init(&c, "TripleDES/CBC/PKCS7", BOTAN_CIPHER_INIT_FLAG_ENCRYPT);
    if (rc == 0) {
        botan_cipher_set_key(c, key, 24);
        botan_cipher_start(c, iv, 8);
        botan_cipher_destroy(c);
    }
    return rc;
}

int ffi_cipher_cfb()
{
    botan_cipher_t c = nullptr;
    int rc = botan_cipher_init(&c, "3DES/CFB", BOTAN_CIPHER_INIT_FLAG_DECRYPT);
    botan_cipher_destroy(c);
    return rc;
}

int ffi_block(const uint8_t key[16], uint8_t block[8])
{
    botan_block_cipher_t bc = nullptr;
    int rc = botan_block_cipher_init(&bc, "DES-EDE");
    if (rc == 0) {
        botan_block_cipher_set_key(bc, key, 16);
        botan_block_cipher_encrypt_blocks(bc, block, block, 1);
        botan_block_cipher_destroy(bc);
    }
    return rc;
}

int ffi_cmac(const uint8_t key[24], const uint8_t *msg, size_t len, uint8_t tag[8])
{
    botan_mac_t m = nullptr;
    int rc = botan_mac_init(&m, "CMAC(TripleDES)", 0);
    if (rc == 0) {
        botan_mac_set_key(m, key, 24);
        botan_mac_update(m, msg, len);
        botan_mac_final(m, tag);
        botan_mac_destroy(m);
    }
    return rc;
}
