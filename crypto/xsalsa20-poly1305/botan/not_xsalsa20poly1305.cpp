// Botan 3.14.1. Symbols that must NOT get the XSalsa20-Poly1305 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label XSalsa20-Poly1305)
// Expected NOT detected:
//   Botan::Sodium::crypto_stream_xsalsa20_xor / crypto_stream_xor                | bare XSalsa20 stream: Salsa20 label (crypto/salsa20)
//   Botan::Sodium::crypto_onetimeauth_poly1305 / crypto_onetimeauth               | bare Poly1305 MAC
//   Botan::Sodium::crypto_aead_xchacha20poly1305_ietf_encrypt                     | ChaCha20-Poly1305 label
//   Botan::Sodium::crypto_box_keypair / crypto_box_beforenm                        | X25519: EC only
//   Botan::AEAD_Mode::create_or_throw("ChaCha20Poly1305", ...)                     | ChaCha20-Poly1305 label
//   Botan::StreamCipher::create_or_throw("Salsa20") + MessageAuthenticationCode::create_or_throw("Poly1305") | hand-composed; Salsa20 label only (known miss for this label)
//   Botan::CryptoBox::encrypt / decrypt (botan/cryptobox, deprecated)              | passphrase box: Serpent/CTR + HMAC(SHA-512) + PBKDF2, nothing NaCl; "box" in the name only

#include <botan/aead.h>
#include <botan/auto_rng.h>
#include <botan/cryptobox.h>
#include <botan/mac.h>
#include <botan/sodium.h>
#include <botan/stream_cipher.h>

#include <cstdint>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;

void bare_stream_and_mac(Bytes &c, const Bytes &m, const uint8_t *nonce, const uint8_t *key)
{
    c.resize(m.size());
    Botan::Sodium::crypto_stream_xsalsa20_xor(c.data(), m.data(), m.size(), nonce, key);
    Botan::Sodium::crypto_stream_xor(c.data(), m.data(), m.size(), nonce, key);
    uint8_t tag[16];
    Botan::Sodium::crypto_onetimeauth_poly1305(tag, c.data(), c.size(), key);
    Botan::Sodium::crypto_onetimeauth(tag, c.data(), c.size(), key);
}

int xchacha_and_key_agreement(Bytes &c, const Bytes &m, const uint8_t *nonce, const uint8_t *key)
{
    c.resize(m.size() + 16);
    unsigned long long clen = 0;
    Botan::Sodium::crypto_aead_xchacha20poly1305_ietf_encrypt(c.data(), &clen, m.data(), m.size(), nullptr, 0, nullptr,
                                                             nonce, key);
    uint8_t pk[32];
    uint8_t sk[32];
    uint8_t shared[32];
    Botan::Sodium::crypto_box_keypair(pk, sk);
    return Botan::Sodium::crypto_box_beforenm(shared, pk, sk);
}

std::unique_ptr<Botan::AEAD_Mode> chacha_aead()
{
    return Botan::AEAD_Mode::create_or_throw("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
}

void hand_composed(Bytes &c, const Bytes &m, const Bytes &key, const Bytes &nonce, const Bytes &mac_key)
{
    auto salsa = Botan::StreamCipher::create_or_throw("Salsa20");
    salsa->set_key(key);
    salsa->set_iv(nonce.data(), nonce.size());
    c = m;
    salsa->cipher1(c.data(), c.size());
    auto poly = Botan::MessageAuthenticationCode::create_or_throw("Poly1305");
    poly->set_key(mac_key);
    poly->update(c);
    auto tag = poly->final();
    c.insert(c.end(), tag.begin(), tag.end());
}

std::string passphrase_box(const Bytes &m, const std::string &passphrase)
{
    Botan::AutoSeeded_RNG rng;
    std::string sealed = Botan::CryptoBox::encrypt(m.data(), m.size(), passphrase, rng);
    return Botan::CryptoBox::decrypt(sealed, passphrase);
}
