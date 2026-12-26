// Monocypher 4.0.3 (monocypher.h). A trap library: it looks like NaCl ("lock" / "box"-style API, X25519, Poly1305)
// but has no Salsa20 at all. Its authenticated encryption is XChaCha20-Poly1305 (crypto_aead_lock, 24-byte nonce) or
// ChaCha20-Poly1305 (crypto_aead_init_djb / _ietf). It is not NaCl-compatible, and nothing here is XSalsa20-Poly1305.
//
// Expected EncryptionAlgorithm usages:
//   (none with label XSalsa20-Poly1305)
// Expected NOT detected:
//   crypto_aead_lock / crypto_aead_unlock                  | XChaCha20-Poly1305: ChaCha20-Poly1305 label (crypto/chacha20-poly1305)
//   crypto_aead_init_x / crypto_aead_write / crypto_aead_read | XChaCha20-Poly1305 stream interface: ChaCha20-Poly1305 label
//   crypto_aead_init_ietf / crypto_aead_init_djb           | ChaCha20-Poly1305 (IETF / DJB nonce): ChaCha20-Poly1305 label
//   crypto_chacha20_x                                      | bare XChaCha20: ChaCha20 label
//   crypto_x25519 / crypto_x25519_public_key               | X25519: EC
//   crypto_poly1305                                        | bare Poly1305 MAC

#include "monocypher.h"

#include <cstdint>
#include <vector>

using Bytes = std::vector<uint8_t>;

bool xchacha_lock(const Bytes &m, const uint8_t key[32], const uint8_t nonce[24])
{
    Bytes c(m.size());
    Bytes back(m.size());
    uint8_t mac[16];
    crypto_aead_lock(c.data(), mac, key, nonce, nullptr, 0, m.data(), m.size());
    return crypto_aead_unlock(back.data(), mac, key, nonce, nullptr, 0, c.data(), c.size()) == 0;
}

void aead_stream(Bytes &c, uint8_t mac[16], const Bytes &m, const uint8_t key[32], const uint8_t nonce24[24],
                 const uint8_t nonce12[12], const uint8_t nonce8[8])
{
    crypto_aead_ctx ctx;
    crypto_aead_init_x(&ctx, key, nonce24);
    crypto_aead_init_ietf(&ctx, key, nonce12);
    crypto_aead_init_djb(&ctx, key, nonce8);
    c.resize(m.size());
    crypto_aead_write(&ctx, c.data(), mac, nullptr, 0, m.data(), m.size());
    Bytes back(m.size());
    crypto_aead_read(&ctx, back.data(), mac, nullptr, 0, c.data(), c.size());
    crypto_wipe(&ctx, sizeof ctx);
}

void key_agreement_and_stream(uint8_t shared[32], const uint8_t sk[32], const uint8_t peer_pk[32], Bytes &c,
                              const Bytes &m, const uint8_t nonce[24])
{
    uint8_t pk[32];
    crypto_x25519_public_key(pk, sk);
    crypto_x25519(shared, sk, peer_pk);
    c.resize(m.size());
    crypto_chacha20_x(c.data(), m.data(), m.size(), shared, nonce, 0);
    uint8_t tag[16];
    crypto_poly1305(tag, c.data(), c.size(), shared);
}
