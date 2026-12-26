// Botan FFI (C API, botan/ffi.h) used from C++. Same case-sensitive "CAST-128" / "CAST5" spec strings as the C++ API.
//
// Expected EncryptionAlgorithm usages:
//   CAST | ffi_cbc_encrypt              | botan_cipher_init(&c, "CAST-128/CBC/PKCS7", BOTAN_CIPHER_INIT_FLAG_ENCRYPT) | Mode=CBC Padding=PKCS7
//   CAST | ffi_cfb_decrypt              | botan_cipher_init(c, "CAST5/CFB", BOTAN_CIPHER_INIT_FLAG_DECRYPT)           | Mode=CFB
//   CAST | ffi_block                    | botan_block_cipher_init(&bc, "CAST-128")                                    | (raw block) KeyLength=128
//   CAST | ffi_cmac                     | botan_mac_init(&m, "CMAC(CAST-128)", 0)                                     | CryptoFunction=MAC
// Expected NOT detected:
//   BOTAN_CIPHER_INIT_FLAG_ENCRYPT / BOTAN_CIPHER_INIT_FLAG_DECRYPT | direction flags
//   botan_cipher_set_key / botan_cipher_start / botan_cipher_update   | algorithm-agnostic

#include <botan/ffi.h>

#include <cstdint>
#include <vector>

int ffi_cbc_encrypt(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, std::vector<uint8_t> &out,
                    const std::vector<uint8_t> &in)
{
    botan_cipher_t c = nullptr;
    if (botan_cipher_init(&c, "CAST-128/CBC/PKCS7", BOTAN_CIPHER_INIT_FLAG_ENCRYPT) != 0) {
        return -1;
    }
    botan_cipher_set_key(c, key.data(), key.size());
    botan_cipher_start(c, iv.data(), iv.size());
    size_t written = 0;
    size_t consumed = 0;
    out.resize(in.size() + 8);
    int rc = botan_cipher_update(c, BOTAN_CIPHER_UPDATE_FLAG_FINAL, out.data(), out.size(), &written, in.data(),
                                 in.size(), &consumed);
    out.resize(written);
    botan_cipher_destroy(c);
    return rc;
}

int ffi_cfb_decrypt(botan_cipher_t *c)
{
    return botan_cipher_init(c, "CAST5/CFB", BOTAN_CIPHER_INIT_FLAG_DECRYPT);
}

int ffi_block(const uint8_t key[16], uint8_t block[8])
{
    botan_block_cipher_t bc = nullptr;
    botan_block_cipher_init(&bc, "CAST-128");
    botan_block_cipher_set_key(bc, key, 16);
    int rc = botan_block_cipher_encrypt_blocks(bc, block, block, 1);
    botan_block_cipher_destroy(bc);
    return rc;
}

int ffi_cmac(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t len, uint8_t out[8])
{
    botan_mac_t m = nullptr;
    botan_mac_init(&m, "CMAC(CAST-128)", 0);
    botan_mac_set_key(m, key, keyLen);
    botan_mac_update(m, msg, len);
    int rc = botan_mac_final(m, out);
    botan_mac_destroy(m);
    return rc;
}
