// Monocypher 3.1.3 (monocypher.h). The 1.x-3.x names: crypto_lock / crypto_unlock and crypto_key_exchange (X25519 +
// HChaCha20) look like NaCl secretbox / box but are XChaCha20-Poly1305 and X25519. Nothing here is XSalsa20-Poly1305.
//
// Expected EncryptionAlgorithm usages:
//   (none with label XSalsa20-Poly1305)
// Expected NOT detected:
//   crypto_lock / crypto_unlock                  | XChaCha20-Poly1305: ChaCha20-Poly1305 label
//   crypto_lock_aead / crypto_unlock_aead        | XChaCha20-Poly1305 with AD: ChaCha20-Poly1305 label
//   crypto_key_exchange                          | X25519 + HChaCha20 key derivation: EC
//   crypto_xchacha20                             | bare XChaCha20: ChaCha20 label

#include "monocypher.h"

#include <cstdint>
#include <vector>

using Bytes = std::vector<uint8_t>;

bool lock_unlock(const Bytes &m, const uint8_t key[32], const uint8_t nonce[24])
{
    Bytes c(m.size());
    Bytes back(m.size());
    uint8_t mac[16];
    crypto_lock(mac, c.data(), key, nonce, m.data(), m.size());
    crypto_lock_aead(mac, c.data(), key, nonce, nullptr, 0, m.data(), m.size());
    if (crypto_unlock_aead(back.data(), key, nonce, mac, nullptr, 0, c.data(), c.size()) != 0)
    {
        return false;
    }
    return crypto_unlock(back.data(), key, nonce, mac, c.data(), c.size()) == 0;
}

void box_like(uint8_t shared[32], const uint8_t sk[32], const uint8_t peer_pk[32], Bytes &c, const Bytes &m,
              const uint8_t nonce[24])
{
    crypto_key_exchange(shared, sk, peer_pk);
    c.resize(m.size());
    crypto_xchacha20(c.data(), m.data(), m.size(), shared, nonce);
}
