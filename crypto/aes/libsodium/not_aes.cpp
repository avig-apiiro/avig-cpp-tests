// False-positive traps for AES detection in libsodium code.
// Expected EncryptionAlgorithm usages:
//   (none for AES in this file)
// Expected NOT detected:
//   crypto_aead_aegis128l_encrypt / crypto_aead_aegis256_encrypt | AEGIS uses the AES round function but is a different algorithm (own label, not AES)
//   crypto_aead_xchacha20poly1305_ietf_encrypt / crypto_aead_chacha20poly1305_ietf_encrypt | ChaCha20-Poly1305
//   crypto_secretbox_easy | XSalsa20-Poly1305
//   crypto_aead_aes256gcm_is_available | CPU capability probe only, nothing encrypted (aes256gcm in the name)

#include <sodium.h>

#include <vector>

void other_aeads(const unsigned char* m, unsigned long long mlen, const unsigned char* n, const unsigned char* k,
                 std::vector<unsigned char>& c)
{
    unsigned long long clen = 0;
    c.resize(mlen + 32);
    crypto_aead_aegis128l_encrypt(c.data(), &clen, m, mlen, nullptr, 0, nullptr, n, k);
    crypto_aead_aegis256_encrypt(c.data(), &clen, m, mlen, nullptr, 0, nullptr, n, k);
    crypto_aead_xchacha20poly1305_ietf_encrypt(c.data(), &clen, m, mlen, nullptr, 0, nullptr, n, k);
    crypto_aead_chacha20poly1305_ietf_encrypt(c.data(), &clen, m, mlen, nullptr, 0, nullptr, n, k);
    crypto_secretbox_easy(c.data(), m, mlen, n, k);
}

bool hardware_aes()
{
    return crypto_aead_aes256gcm_is_available() == 1;
}
