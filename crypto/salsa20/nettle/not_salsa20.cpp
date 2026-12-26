// Nettle 4.0. Symbols that must NOT get the Salsa20 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label Salsa20)
// Expected NOT detected:
//   chacha_set_key / chacha_set_nonce / chacha_crypt (nettle/chacha.h) | ChaCha20, different algorithm; same file layout as salsa20.h
//   struct salsa20_ctx declared but never keyed                       | type only, no cipher call
//   user function salsa20_like_mix                                     | substring only

#include <nettle/chacha.h>
#include <nettle/salsa20.h>

#include <cstdint>
#include <vector>

void chacha_trap(const uint8_t (&key)[CHACHA_KEY_SIZE], const uint8_t (&nonce)[CHACHA_NONCE_SIZE], std::vector<uint8_t> &data)
{
    chacha_ctx ctx;
    chacha_set_key(&ctx, key);
    chacha_set_nonce(&ctx, nonce);
    chacha_crypt(&ctx, data.size(), data.data(), data.data());
}

struct Holder
{
    salsa20_ctx unused_ctx;
};

uint32_t salsa20_like_mix(uint32_t a, uint32_t b)
{
    return (a + b) << 7 | (a + b) >> 25;
}
