// Expected EncryptionAlgorithm usages:
//   (none for ChaCha20-Poly1305)
// Expected NOT detected:
//   crypto_secretbox_easy                 | default secretbox is XSalsa20-Poly1305, not ChaCha20-Poly1305
//   crypto_box_easy                       | default box is curve25519xsalsa20poly1305
//   crypto_aead_aes256gcm_encrypt         | AES-256-GCM
//   crypto_stream_chacha20_xor            | plain ChaCha20 stream cipher (label "ChaCha20", researched separately)
//   crypto_stream_chacha20_ietf_xor       | plain ChaCha20 (IETF) stream cipher
//   crypto_stream_xchacha20_xor           | plain XChaCha20 stream cipher
//   crypto_core_hchacha20                 | HChaCha20 subkey derivation core, no AEAD
//   crypto_onetimeauth_poly1305           | standalone Poly1305 MAC
//   crypto_aead_chacha20poly1305_ietf_KEYBYTES | size constant alone, no operation

#include <sodium.h>

#include <vector>

using Bytes = std::vector<unsigned char>;

void DefaultSecretBox(Bytes& out, const Bytes& m, const unsigned char* n, const unsigned char* k)
{
    out.resize(m.size() + crypto_secretbox_MACBYTES);
    crypto_secretbox_easy(out.data(), m.data(), m.size(), n, k);
}

void DefaultBox(Bytes& out, const Bytes& m, const unsigned char* n, const unsigned char* pk, const unsigned char* sk)
{
    out.resize(m.size() + crypto_box_MACBYTES);
    if (crypto_box_easy(out.data(), m.data(), m.size(), n, pk, sk) != 0) {
        out.clear();
    }
}

void AesGcm(Bytes& out, const Bytes& m, const unsigned char* n, const unsigned char* k)
{
    out.resize(m.size() + crypto_aead_aes256gcm_ABYTES);
    unsigned long long outLen = 0;
    crypto_aead_aes256gcm_encrypt(out.data(), &outLen, m.data(), m.size(), nullptr, 0, nullptr, n, k);
}

void PlainChaCha20(Bytes& out, const Bytes& m, const unsigned char* n, const unsigned char* k)
{
    out.resize(m.size());
    crypto_stream_chacha20_xor(out.data(), m.data(), m.size(), n, k);
    crypto_stream_chacha20_ietf_xor(out.data(), m.data(), m.size(), n, k);
    crypto_stream_xchacha20_xor(out.data(), m.data(), m.size(), n, k);
}

void HChaCha20(unsigned char subkey[32], const unsigned char in[16], const unsigned char k[32])
{
    crypto_core_hchacha20(subkey, in, k, nullptr);
}

void Poly1305Only(unsigned char mac[crypto_onetimeauth_poly1305_BYTES], const Bytes& m, const unsigned char* k)
{
    crypto_onetimeauth_poly1305(mac, m.data(), m.size(), k);
}

size_t KeySizeOnly()
{
    return crypto_aead_chacha20poly1305_ietf_KEYBYTES;
}
