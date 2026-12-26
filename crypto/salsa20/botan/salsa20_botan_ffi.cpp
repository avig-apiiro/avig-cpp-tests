// Botan 2.x / 3.x C FFI, header botan/ffi.h. botan_cipher_init forwards its name argument to Cipher_Mode::create,
// which accepts the stream cipher spec "Salsa20" (exact, case-sensitive).
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | ffi_encrypt | botan_cipher_init(&c, "Salsa20", BOTAN_CIPHER_INIT_FLAG_ENCRYPT) | KeyLength=256 (32-byte key)
//   Salsa20 | ffi_decrypt | botan_cipher_init(&c, "Salsa20", BOTAN_CIPHER_INIT_FLAG_DECRYPT) | KeyLength=runtime
// Expected NOT detected:
//   botan_cipher_set_key / botan_cipher_start / botan_cipher_update / botan_cipher_destroy | generic plumbing

#include <botan/ffi.h>

#include <vector>

int ffi_encrypt(const uint8_t key[32], const uint8_t iv[8], std::vector<uint8_t> &data)
{
    botan_cipher_t cipher = nullptr;
    if (botan_cipher_init(&cipher, "Salsa20", BOTAN_CIPHER_INIT_FLAG_ENCRYPT) != 0)
    {
        return -1;
    }
    botan_cipher_set_key(cipher, key, 32);
    botan_cipher_start(cipher, iv, 8);
    std::vector<uint8_t> out(data.size());
    size_t written = 0;
    size_t consumed = 0;
    int rc = botan_cipher_update(cipher, BOTAN_CIPHER_UPDATE_FLAG_FINAL, out.data(), out.size(), &written, data.data(),
                                 data.size(), &consumed);
    botan_cipher_destroy(cipher);
    data.swap(out);
    return rc;
}

int ffi_decrypt(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, std::vector<uint8_t> &data)
{
    botan_cipher_t cipher = nullptr;
    if (botan_cipher_init(&cipher, "Salsa20", BOTAN_CIPHER_INIT_FLAG_DECRYPT) != 0)
    {
        return -1;
    }
    botan_cipher_set_key(cipher, key.data(), key.size());
    botan_cipher_start(cipher, iv.data(), iv.size());
    std::vector<uint8_t> out(data.size());
    size_t written = 0;
    size_t consumed = 0;
    int rc = botan_cipher_update(cipher, BOTAN_CIPHER_UPDATE_FLAG_FINAL, out.data(), out.size(), &written, data.data(),
                                 data.size(), &consumed);
    botan_cipher_destroy(cipher);
    data.swap(out);
    return rc;
}
