// Botan C FFI (<botan/ffi.h>), used from C++ and from other language bindings.
// Expected EncryptionAlgorithm usages:
//   ChaCha20 | ffi_encrypt | botan_cipher_init(..., "ChaCha(20)", ...) | KeyLength=256
//   ChaCha20 | ffi_decrypt | botan_cipher_init(..., "ChaCha20", ...)   | KeyLength=256
// Expected NOT detected:
//   botan_cipher_update / botan_cipher_destroy | algorithm-agnostic

#include <botan/ffi.h>

#include <vector>

int ffi_encrypt(const std::vector<uint8_t> &key, const std::vector<uint8_t> &nonce, std::vector<uint8_t> &buf)
{
    botan_cipher_t cipher = nullptr;
    botan_cipher_init(&cipher, "ChaCha(20)", BOTAN_CIPHER_INIT_FLAG_ENCRYPT);
    botan_cipher_set_key(cipher, key.data(), key.size());
    botan_cipher_start(cipher, nonce.data(), nonce.size());
    size_t written = 0, consumed = 0;
    botan_cipher_update(cipher, BOTAN_CIPHER_UPDATE_FLAG_FINAL, buf.data(), buf.size(), &written, buf.data(), buf.size(),
                        &consumed);
    return botan_cipher_destroy(cipher);
}

int ffi_decrypt(const std::vector<uint8_t> &key, const std::vector<uint8_t> &nonce)
{
    botan_cipher_t cipher = nullptr;
    int rc = botan_cipher_init(&cipher, "ChaCha20", BOTAN_CIPHER_INIT_FLAG_DECRYPT);
    botan_cipher_set_key(cipher, key.data(), key.size());
    botan_cipher_start(cipher, nonce.data(), nonce.size());
    botan_cipher_destroy(cipher);
    return rc;
}
