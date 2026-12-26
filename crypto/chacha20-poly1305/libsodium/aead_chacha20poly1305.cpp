// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | SealIetf                 | crypto_aead_chacha20poly1305_ietf_keygen            | KeyLength=256 Variant=IETF NonceLength=96
//   ChaCha20-Poly1305 | SealIetf                 | crypto_aead_chacha20poly1305_ietf_encrypt           | KeyLength=256 Variant=IETF NonceLength=96
//   ChaCha20-Poly1305 | OpenIetf                 | crypto_aead_chacha20poly1305_ietf_decrypt           | KeyLength=256 Variant=IETF
//   ChaCha20-Poly1305 | SealIetfDetached         | crypto_aead_chacha20poly1305_ietf_encrypt_detached  | KeyLength=256 Variant=IETF
//   ChaCha20-Poly1305 | OpenIetfDetached         | crypto_aead_chacha20poly1305_ietf_decrypt_detached  | KeyLength=256 Variant=IETF
//   ChaCha20-Poly1305 | SealOriginal             | crypto_aead_chacha20poly1305_keygen                 | KeyLength=256 Variant=Original NonceLength=64
//   ChaCha20-Poly1305 | SealOriginal             | crypto_aead_chacha20poly1305_encrypt                | KeyLength=256 Variant=Original NonceLength=64
//   ChaCha20-Poly1305 | OpenOriginal             | crypto_aead_chacha20poly1305_decrypt                | KeyLength=256 Variant=Original
//   ChaCha20-Poly1305 | SealOriginalDetached     | crypto_aead_chacha20poly1305_encrypt_detached       | KeyLength=256 Variant=Original
//   ChaCha20-Poly1305 | OpenOriginalDetached     | crypto_aead_chacha20poly1305_decrypt_detached       | KeyLength=256 Variant=Original
//   ChaCha20-Poly1305 | SealX                    | crypto_aead_xchacha20poly1305_ietf_keygen           | KeyLength=256 Variant=XChaCha20-Poly1305 NonceLength=192
//   ChaCha20-Poly1305 | SealX                    | crypto_aead_xchacha20poly1305_ietf_encrypt          | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | OpenX                    | crypto_aead_xchacha20poly1305_ietf_decrypt          | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | SealXDetached            | crypto_aead_xchacha20poly1305_ietf_encrypt_detached | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | OpenXDetached            | crypto_aead_xchacha20poly1305_ietf_decrypt_detached | KeyLength=256 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | AeadSealFn alias         | crypto_aead_xchacha20poly1305_ietf_encrypt (function pointer, not called) | KeyLength=256 Variant=XChaCha20-Poly1305
// Expected NOT detected:
//   crypto_aead_chacha20poly1305_IETF_NPUBBYTES / _ietf_ABYTES / _KEYBYTES | size constants only; a usage is already reported by the call beside them
//   sodium_init / randombytes_buf                                          | library setup / RNG

#include <sodium.h>

#include <array>
#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes SealIetf(const Bytes& message, const Bytes& ad,
               std::array<unsigned char, crypto_aead_chacha20poly1305_IETF_NPUBBYTES>& nonce,
               std::array<unsigned char, crypto_aead_chacha20poly1305_IETF_KEYBYTES>& key)
{
    crypto_aead_chacha20poly1305_ietf_keygen(key.data());
    randombytes_buf(nonce.data(), nonce.size());
    Bytes out(message.size() + crypto_aead_chacha20poly1305_IETF_ABYTES);
    unsigned long long outLen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &outLen, message.data(), message.size(), ad.data(),
                                              ad.size(), nullptr, nonce.data(), key.data());
    out.resize(outLen);
    return out;
}

bool OpenIetf(const Bytes& sealed, const unsigned char* nonce, const unsigned char* key, Bytes& plain)
{
    plain.resize(sealed.size());
    unsigned long long plainLen = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(plain.data(), &plainLen, nullptr, sealed.data(), sealed.size(),
                                                  nullptr, 0, nonce, key) != 0) {
        return false;
    }
    plain.resize(plainLen);
    return true;
}

void SealIetfDetached(const Bytes& message, const unsigned char* nonce, const unsigned char* key, Bytes& out,
                      unsigned char mac[crypto_aead_chacha20poly1305_ietf_ABYTES])
{
    out.resize(message.size());
    unsigned long long macLen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt_detached(out.data(), mac, &macLen, message.data(), message.size(),
                                                       nullptr, 0, nullptr, nonce, key);
}

bool OpenIetfDetached(const Bytes& cipherText, const unsigned char* mac, const unsigned char* nonce,
                      const unsigned char* key, Bytes& plain)
{
    plain.resize(cipherText.size());
    return crypto_aead_chacha20poly1305_ietf_decrypt_detached(plain.data(), nullptr, cipherText.data(),
                                                              cipherText.size(), mac, nullptr, 0, nonce, key) == 0;
}

Bytes SealOriginal(const Bytes& message, const unsigned char nonce[crypto_aead_chacha20poly1305_NPUBBYTES],
                   unsigned char key[crypto_aead_chacha20poly1305_KEYBYTES])
{
    crypto_aead_chacha20poly1305_keygen(key);
    Bytes out(message.size() + crypto_aead_chacha20poly1305_ABYTES);
    unsigned long long outLen = 0;
    crypto_aead_chacha20poly1305_encrypt(out.data(), &outLen, message.data(), message.size(), nullptr, 0, nullptr,
                                         nonce, key);
    return out;
}

bool OpenOriginal(const Bytes& sealed, const unsigned char* nonce, const unsigned char* key, Bytes& plain)
{
    plain.resize(sealed.size());
    unsigned long long plainLen = 0;
    return crypto_aead_chacha20poly1305_decrypt(plain.data(), &plainLen, nullptr, sealed.data(), sealed.size(),
                                                nullptr, 0, nonce, key) == 0;
}

void SealOriginalDetached(const Bytes& message, const unsigned char* nonce, const unsigned char* key, Bytes& out,
                          unsigned char* mac)
{
    out.resize(message.size());
    crypto_aead_chacha20poly1305_encrypt_detached(out.data(), mac, nullptr, message.data(), message.size(), nullptr,
                                                  0, nullptr, nonce, key);
}

bool OpenOriginalDetached(const Bytes& cipherText, const unsigned char* mac, const unsigned char* nonce,
                          const unsigned char* key, Bytes& plain)
{
    plain.resize(cipherText.size());
    return crypto_aead_chacha20poly1305_decrypt_detached(plain.data(), nullptr, cipherText.data(), cipherText.size(),
                                                         mac, nullptr, 0, nonce, key) == 0;
}

Bytes SealX(const Bytes& message, unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES])
{
    crypto_aead_xchacha20poly1305_ietf_keygen(key);
    std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());
    Bytes out(nonce.begin(), nonce.end());
    out.resize(nonce.size() + message.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long cLen = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + nonce.size(), &cLen, message.data(), message.size(),
                                               nullptr, 0, nullptr, nonce.data(), key);
    return out;
}

bool OpenX(const Bytes& sealed, const unsigned char* key, Bytes& plain)
{
    const auto nonceLen = crypto_aead_xchacha20poly1305_ietf_npubbytes();
    plain.resize(sealed.size());
    unsigned long long plainLen = 0;
    return crypto_aead_xchacha20poly1305_ietf_decrypt(plain.data(), &plainLen, nullptr, sealed.data() + nonceLen,
                                                      sealed.size() - nonceLen, nullptr, 0, sealed.data(), key) == 0;
}

void SealXDetached(const Bytes& message, const unsigned char* nonce, const unsigned char* key, Bytes& out,
                   unsigned char* mac)
{
    out.resize(message.size());
    crypto_aead_xchacha20poly1305_ietf_encrypt_detached(out.data(), mac, nullptr, message.data(), message.size(),
                                                        nullptr, 0, nullptr, nonce, key);
}

bool OpenXDetached(const Bytes& cipherText, const unsigned char* mac, const unsigned char* nonce,
                   const unsigned char* key, Bytes& plain)
{
    plain.resize(cipherText.size());
    return crypto_aead_xchacha20poly1305_ietf_decrypt_detached(plain.data(), nullptr, cipherText.data(),
                                                               cipherText.size(), mac, nullptr, 0, nonce, key) == 0;
}

using AeadSealFn = int (*)(unsigned char*, unsigned long long*, const unsigned char*, unsigned long long,
                           const unsigned char*, unsigned long long, const unsigned char*, const unsigned char*,
                           const unsigned char*);

AeadSealFn PickSealFunction()
{
    AeadSealFn seal = &crypto_aead_xchacha20poly1305_ietf_encrypt;
    return seal;
}
