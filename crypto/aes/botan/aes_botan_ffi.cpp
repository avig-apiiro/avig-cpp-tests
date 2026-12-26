// Botan C FFI (<botan/ffi.h>), used from C++ and from language bindings. AES named only by the string argument,
// same spec grammar and case-sensitivity as the C++ factories.
// Expected EncryptionAlgorithm usages:
//   AES | ffi_gcm_encrypt   | botan_cipher_init "AES-256/GCM"        | KeyLength=256 Mode=GCM
//   AES | ffi_cbc_decrypt   | botan_cipher_init "AES-128/CBC/PKCS7"  | KeyLength=128 Mode=CBC Padding=PKCS7
//   AES | ffi_block         | botan_block_cipher_init "AES-192"      | KeyLength=192 Mode=ECB (raw block)
//   AES | ffi_cmac          | botan_mac_init "CMAC(AES-256)"         | KeyLength=256 CryptoFunction=MAC
// Expected NOT detected:
//   botan_cipher_set_key / botan_cipher_start / botan_cipher_update / botan_cipher_destroy | cipher-agnostic
//   BOTAN_CIPHER_INIT_FLAG_ENCRYPT / BOTAN_CIPHER_INIT_FLAG_DECRYPT | direction flags

#include <botan/ffi.h>

#include <cstdint>
#include <vector>

std::vector<uint8_t> ffi_gcm_encrypt(const uint8_t key[32], const uint8_t nonce[12], const std::vector<uint8_t>& pt)
{
    botan_cipher_t cipher = nullptr;
    botan_cipher_init(&cipher, "AES-256/GCM", BOTAN_CIPHER_INIT_FLAG_ENCRYPT);
    botan_cipher_set_key(cipher, key, 32);
    botan_cipher_start(cipher, nonce, 12);
    std::vector<uint8_t> out(pt.size() + 16);
    size_t written = 0;
    size_t consumed = 0;
    botan_cipher_update(cipher, BOTAN_CIPHER_UPDATE_FLAG_FINAL, out.data(), out.size(), &written, pt.data(), pt.size(),
                        &consumed);
    botan_cipher_destroy(cipher);
    out.resize(written);
    return out;
}

int ffi_cbc_decrypt(botan_cipher_t* out)
{
    return botan_cipher_init(out, "AES-128/CBC/PKCS7", BOTAN_CIPHER_INIT_FLAG_DECRYPT);
}

void ffi_block(const uint8_t key[24], uint8_t block[16])
{
    botan_block_cipher_t bc = nullptr;
    botan_block_cipher_init(&bc, "AES-192");
    botan_block_cipher_set_key(bc, key, 24);
    botan_block_cipher_encrypt_blocks(bc, block, block, 1);
    botan_block_cipher_destroy(bc);
}

void ffi_cmac(const uint8_t key[32], const uint8_t* msg, size_t n, uint8_t tag[16])
{
    botan_mac_t mac = nullptr;
    botan_mac_init(&mac, "CMAC(AES-256)", 0);
    botan_mac_set_key(mac, key, 32);
    botan_mac_update(mac, msg, n);
    botan_mac_final(mac, tag);
    botan_mac_destroy(mac);
}
