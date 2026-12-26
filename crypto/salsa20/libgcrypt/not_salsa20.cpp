// libgcrypt 1.12.2. Symbols that must NOT get the Salsa20 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label Salsa20)
// Expected NOT detected:
//   gcry_kdf_derive(..., GCRY_KDF_SCRYPT, ...)                   | scrypt KDF (Salsa20/8 core internally), not encryption
//   gcry_cipher_open(..., GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, ...) | ChaCha20, same mode constant
//   gcry_cipher_get_algo_keylen(GCRY_CIPHER_SALSA20) / gcry_cipher_algo_name(GCRY_CIPHER_SALSA20R12) | metadata queries, no cipher handle
//   gcry_cipher_map_name("CHACHA20")                              | ChaCha20 name

#include <gcrypt.h>

#include <string>
#include <vector>

gpg_error_t derive_scrypt(const std::string &password, const std::vector<unsigned char> &salt, std::vector<unsigned char> &out)
{
    out.resize(32);
    return gcry_kdf_derive(password.data(), password.size(), GCRY_KDF_SCRYPT, 16384, salt.data(), salt.size(), 8, out.size(),
                           out.data());
}

gcry_error_t chacha_stream(const unsigned char (&key)[32], std::vector<unsigned char> &data)
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_error_t err = gcry_cipher_open(&handle, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, 0);
    if (err)
    {
        return err;
    }
    gcry_cipher_setkey(handle, key, sizeof key);
    err = gcry_cipher_encrypt(handle, data.data(), data.size(), nullptr, 0);
    gcry_cipher_close(handle);
    return err;
}

std::string metadata_only()
{
    size_t keylen = gcry_cipher_get_algo_keylen(GCRY_CIPHER_SALSA20);
    std::string name = gcry_cipher_algo_name(GCRY_CIPHER_SALSA20R12);
    int chacha = gcry_cipher_map_name("CHACHA20");
    return name + std::to_string(keylen + chacha);
}
