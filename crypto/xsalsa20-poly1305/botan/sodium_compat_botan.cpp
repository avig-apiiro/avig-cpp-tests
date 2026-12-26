// Botan 3.14.1 (also Botan 2.11+), header botan/sodium.h, namespace Botan::Sodium: "partial compatibility
// implementation of the libsodium API" (module compat/sodium, BOTAN_HAS_SODIUM_API). Same function names as libsodium,
// built on Botan's Salsa20 (24-byte nonce = XSalsa20) + Poly1305 + X25519. Covers secretbox and box (no sealed box:
// crypto_box_seal does not exist here). Botan has no other XSalsa20-Poly1305 API: AEAD_Mode/Cipher_Mode accept only
// "ChaCha20Poly1305", never an XSalsa20 construction.
//
// Expected EncryptionAlgorithm usages:
//   XSalsa20-Poly1305 | secretbox_easy_roundtrip   | Botan::Sodium::crypto_secretbox_easy                 | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_easy_roundtrip   | Botan::Sodium::crypto_secretbox_open_easy            | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | secretbox_easy_roundtrip   | Botan::Sodium::crypto_secretbox_keygen               | KeyLength=256 CryptoFunction=keygen
//   XSalsa20-Poly1305 | secretbox_detached         | crypto_secretbox_detached (after using namespace Botan::Sodium) | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_detached         | crypto_secretbox_open_detached (unqualified)          | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | secretbox_nacl_names       | sodium::crypto_secretbox (namespace alias)            | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_nacl_names       | sodium::crypto_secretbox_open                         | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | secretbox_nacl_names       | sodium::crypto_secretbox_xsalsa20poly1305             | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_nacl_names       | sodium::crypto_secretbox_xsalsa20poly1305_open        | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | secretbox_nacl_names       | sodium::crypto_secretbox_xsalsa20poly1305_keygen      | KeyLength=256 CryptoFunction=keygen
//   XSalsa20-Poly1305 | box_roundtrip              | Botan::Sodium::crypto_box_easy                        | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_roundtrip              | Botan::Sodium::crypto_box_open_easy                   | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_roundtrip              | Botan::Sodium::crypto_box_detached                    | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_roundtrip              | Botan::Sodium::crypto_box_open_detached               | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | Botan::Sodium::crypto_box_easy_afternm                | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | Botan::Sodium::crypto_box_open_easy_afternm           | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | Botan::Sodium::crypto_box_detached_afternm            | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | Botan::Sodium::crypto_box_open_detached_afternm       | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_names             | Botan::Sodium::crypto_box / crypto_box_open           | KeyLength=256 (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_names             | Botan::Sodium::crypto_box_afternm / crypto_box_open_afternm | KeyLength=256 (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_names             | Botan::Sodium::crypto_box_curve25519xsalsa20poly1305 / _open | KeyLength=256 (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_names             | Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_afternm / _open_afternm | KeyLength=256 (+ EC X25519)
// Expected NOT detected (as XSalsa20-Poly1305; EC X25519 only):
//   Botan::Sodium::crypto_box_keypair / crypto_box_seed_keypair / crypto_box_beforenm               | key generation / shared key
//   Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_keypair / _seed_keypair / _beforenm        | same, explicit names
// Expected NOT detected:
//   Botan::Sodium::crypto_secretbox_KEYBYTES / crypto_box_MACBYTES / crypto_secretbox_primitive()    | constants and name queries
//   Botan::Sodium::sodium_init / randombytes_buf                                                    | generic calls

#include <botan/sodium.h>

#include <array>
#include <cstdint>
#include <vector>

using Bytes = std::vector<uint8_t>;

namespace sodium = Botan::Sodium;

bool secretbox_easy_roundtrip(const Bytes &m, const uint8_t nonce[Botan::Sodium::crypto_secretbox_NONCEBYTES])
{
    uint8_t key[Botan::Sodium::crypto_secretbox_KEYBYTES];
    Botan::Sodium::crypto_secretbox_keygen(key);
    Bytes c(m.size() + Botan::Sodium::crypto_secretbox_MACBYTES);
    Botan::Sodium::crypto_secretbox_easy(c.data(), m.data(), m.size(), nonce, key);
    Bytes back(m.size());
    return Botan::Sodium::crypto_secretbox_open_easy(back.data(), c.data(), c.size(), nonce, key) == 0;
}

bool secretbox_detached(const Bytes &m, const uint8_t *nonce, const uint8_t *key)
{
    using namespace Botan::Sodium;
    Bytes c(m.size());
    Bytes back(m.size());
    std::array<uint8_t, crypto_secretbox_MACBYTES> mac{};
    crypto_secretbox_detached(c.data(), mac.data(), m.data(), m.size(), nonce, key);
    return crypto_secretbox_open_detached(back.data(), c.data(), mac.data(), c.size(), nonce, key) == 0;
}

int secretbox_nacl_names(const Bytes &padded_m, const uint8_t *nonce)
{
    uint8_t key[sodium::crypto_secretbox_xsalsa20poly1305_KEYBYTES];
    sodium::crypto_secretbox_xsalsa20poly1305_keygen(key);
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (sodium::crypto_secretbox(c.data(), padded_m.data(), padded_m.size(), nonce, key) != 0)
    {
        return -1;
    }
    if (sodium::crypto_secretbox_open(back.data(), c.data(), c.size(), nonce, key) != 0)
    {
        return -1;
    }
    sodium::crypto_secretbox_xsalsa20poly1305(c.data(), padded_m.data(), padded_m.size(), nonce, key);
    return sodium::crypto_secretbox_xsalsa20poly1305_open(back.data(), c.data(), c.size(), nonce, key);
}

bool box_roundtrip(const Bytes &m, const uint8_t *nonce)
{
    uint8_t pk[Botan::Sodium::crypto_box_PUBLICKEYBYTES];
    uint8_t sk[Botan::Sodium::crypto_box_SECRETKEYBYTES];
    Botan::Sodium::crypto_box_keypair(pk, sk);
    Bytes c(m.size() + Botan::Sodium::crypto_box_MACBYTES);
    Bytes back(m.size());
    if (Botan::Sodium::crypto_box_easy(c.data(), m.data(), m.size(), nonce, pk, sk) != 0)
    {
        return false;
    }
    if (Botan::Sodium::crypto_box_open_easy(back.data(), c.data(), c.size(), nonce, pk, sk) != 0)
    {
        return false;
    }
    Bytes dc(m.size());
    uint8_t mac[Botan::Sodium::crypto_box_MACBYTES];
    Botan::Sodium::crypto_box_detached(dc.data(), mac, m.data(), m.size(), nonce, pk, sk);
    return Botan::Sodium::crypto_box_open_detached(back.data(), dc.data(), mac, dc.size(), nonce, pk, sk) == 0;
}

bool box_precomputed(const Bytes &m, const uint8_t *nonce, const uint8_t *pk, const uint8_t *sk)
{
    uint8_t k[Botan::Sodium::crypto_box_BEFORENMBYTES];
    if (Botan::Sodium::crypto_box_beforenm(k, pk, sk) != 0)
    {
        return false;
    }
    Bytes c(m.size() + Botan::Sodium::crypto_box_MACBYTES);
    Bytes back(m.size());
    Botan::Sodium::crypto_box_easy_afternm(c.data(), m.data(), m.size(), nonce, k);
    if (Botan::Sodium::crypto_box_open_easy_afternm(back.data(), c.data(), c.size(), nonce, k) != 0)
    {
        return false;
    }
    Bytes dc(m.size());
    uint8_t mac[Botan::Sodium::crypto_box_MACBYTES];
    Botan::Sodium::crypto_box_detached_afternm(dc.data(), mac, m.data(), m.size(), nonce, k);
    return Botan::Sodium::crypto_box_open_detached_afternm(back.data(), dc.data(), mac, dc.size(), nonce, k) == 0;
}

int box_nacl_names(const Bytes &padded_m, const uint8_t *nonce, const uint8_t *seed)
{
    uint8_t pk[32];
    uint8_t sk[32];
    uint8_t k[32];
    Botan::Sodium::crypto_box_seed_keypair(pk, sk, seed);
    Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_seed_keypair(pk, sk, seed);
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    Botan::Sodium::crypto_box(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk);
    if (Botan::Sodium::crypto_box_open(back.data(), c.data(), c.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_beforenm(k, pk, sk);
    Botan::Sodium::crypto_box_afternm(c.data(), padded_m.data(), padded_m.size(), nonce, k);
    if (Botan::Sodium::crypto_box_open_afternm(back.data(), c.data(), c.size(), nonce, k) != 0)
    {
        return -1;
    }
    Botan::Sodium::crypto_box_curve25519xsalsa20poly1305(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk);
    if (Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_open(back.data(), c.data(), c.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_afternm(c.data(), padded_m.data(), padded_m.size(), nonce, k);
    return Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_open_afternm(back.data(), c.data(), c.size(), nonce, k);
}
