// Expected EncryptionAlgorithm usages:
//   (none with label ChaCha20)
// Expected NOT detected:
//   crypto_aead_chacha20poly1305_encrypt / _ietf_encrypt / crypto_aead_xchacha20poly1305_ietf_encrypt | ChaCha20-Poly1305 AEAD - separate label; names contain "chacha20"
//   crypto_secretstream_xchacha20poly1305_init_push   | XChaCha20-Poly1305 secretstream (AEAD label)
//   crypto_secretbox_xchacha20poly1305_easy           | XChaCha20-Poly1305 secretbox (AEAD label)
//   crypto_box_curve25519xchacha20poly1305_easy       | X25519 + XChaCha20-Poly1305 box (AEAD/KEX labels)
//   crypto_core_hchacha20                             | HChaCha20 subkey derivation core, not encryption
//   crypto_stream / crypto_stream_xor                 | generic crypto_stream is XSalsa20, not ChaCha20
//   crypto_stream_salsa20_xor / crypto_stream_xsalsa20_xor / crypto_stream_salsa2012_xor | Salsa20 family, different algorithm
//   randombytes_buf_deterministic                     | CSPRNG output (ChaCha20 internally) - RNG, not an encryption use

#include <sodium.h>

#include <vector>

using Bytes = std::vector<unsigned char>;

void aead_traps(Bytes &c, const Bytes &m, const unsigned char *npub, const unsigned char *k)
{
    unsigned long long clen = 0;
    c.resize(m.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    crypto_aead_chacha20poly1305_encrypt(c.data(), &clen, m.data(), m.size(), nullptr, 0, nullptr, npub, k);
    crypto_aead_chacha20poly1305_ietf_encrypt(c.data(), &clen, m.data(), m.size(), nullptr, 0, nullptr, npub, k);
    crypto_aead_xchacha20poly1305_ietf_encrypt(c.data(), &clen, m.data(), m.size(), nullptr, 0, nullptr, npub, k);
}

void secretstream_trap(const unsigned char k[crypto_secretstream_xchacha20poly1305_KEYBYTES])
{
    crypto_secretstream_xchacha20poly1305_state st;
    unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    crypto_secretstream_xchacha20poly1305_init_push(&st, header, k);
}

void box_traps(Bytes &c, const Bytes &m, const unsigned char *n, const unsigned char *k, const unsigned char *pk,
               const unsigned char *sk)
{
    c.resize(m.size() + crypto_secretbox_xchacha20poly1305_MACBYTES);
    crypto_secretbox_xchacha20poly1305_easy(c.data(), m.data(), m.size(), n, k);
    crypto_box_curve25519xchacha20poly1305_easy(c.data(), m.data(), m.size(), n, pk, sk);
}

void core_and_salsa_traps(Bytes &buf, const unsigned char *n8, const unsigned char *n24, const unsigned char *k,
                          const unsigned char *in16)
{
    unsigned char subkey[crypto_core_hchacha20_OUTPUTBYTES];
    crypto_core_hchacha20(subkey, in16, k, nullptr);
    crypto_stream(buf.data(), buf.size(), n24, k);
    crypto_stream_xor(buf.data(), buf.data(), buf.size(), n24, k);
    crypto_stream_salsa20_xor(buf.data(), buf.data(), buf.size(), n8, k);
    crypto_stream_xsalsa20_xor(buf.data(), buf.data(), buf.size(), n24, k);
    crypto_stream_salsa2012_xor(buf.data(), buf.data(), buf.size(), n8, k);
}

void rng_trap(Bytes &buf, const unsigned char seed[randombytes_SEEDBYTES])
{
    randombytes_buf_deterministic(buf.data(), buf.size(), seed);
}
