// Crypto++ 8.9.0. Symbols next to the NaCl secretbox/box that must NOT get the XSalsa20-Poly1305 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label XSalsa20-Poly1305)
// Expected NOT detected:
//   CryptoPP::NaCl::crypto_stream / crypto_stream_xor                 | bare XSalsa20 stream: Salsa20 label (crypto/salsa20)
//   CryptoPP::NaCl::crypto_onetimeauth / crypto_onetimeauth_verify    | bare Poly1305 one-time MAC
//   CryptoPP::NaCl::crypto_core_hsalsa20                              | HSalsa20 core, building block
//   CryptoPP::NaCl::crypto_box_keypair / crypto_box_beforenm          | X25519: EC only
//   CryptoPP::NaCl::crypto_scalarmult                                 | raw X25519: EC only
//   CryptoPP::XSalsa20::Encryption + CryptoPP::Poly1305TLS            | hand-composed XSalsa20 + Poly1305: Salsa20 label on XSalsa20 only (no construction is named; known miss for this label)
//   CryptoPP::XChaCha20Poly1305::Encryption                           | XChaCha20-Poly1305: ChaCha20-Poly1305 label

#include <cryptopp/chachapoly.h>
#include <cryptopp/naclite.h>
#include <cryptopp/poly1305.h>
#include <cryptopp/salsa.h>

#include <vector>

using CryptoPP::byte;
using Bytes = std::vector<byte>;

void bare_stream_and_mac(Bytes &c, const Bytes &m, const byte *nonce, const byte *key)
{
    c.resize(m.size());
    CryptoPP::NaCl::crypto_stream_xor(c.data(), m.data(), m.size(), nonce, key);
    CryptoPP::NaCl::crypto_stream(c.data(), c.size(), nonce, key);
    byte tag[CryptoPP::NaCl::crypto_onetimeauth_BYTES];
    CryptoPP::NaCl::crypto_onetimeauth(tag, c.data(), c.size(), key);
    CryptoPP::NaCl::crypto_onetimeauth_verify(tag, c.data(), c.size(), key);
}

int key_agreement_only(byte shared[CryptoPP::NaCl::crypto_box_BEFORENMBYTES])
{
    byte pk[CryptoPP::NaCl::crypto_box_PUBLICKEYBYTES];
    byte sk[CryptoPP::NaCl::crypto_box_SECRETKEYBYTES];
    byte q[CryptoPP::NaCl::crypto_scalarmult_BYTES];
    CryptoPP::NaCl::crypto_box_keypair(pk, sk);
    CryptoPP::NaCl::crypto_scalarmult(q, sk, pk);
    return CryptoPP::NaCl::crypto_box_beforenm(shared, pk, sk);
}

void hsalsa20(byte out[32], const byte in[16], const byte key[32], const byte c[16])
{
    CryptoPP::NaCl::crypto_core_hsalsa20(out, in, key, c);
}

void hand_composed(Bytes &c, Bytes &tag, const Bytes &m, const byte key[32], const byte nonce[24], const byte mac_key[32])
{
    CryptoPP::XSalsa20::Encryption enc(key, 32, nonce);
    c.resize(m.size());
    enc.ProcessData(c.data(), m.data(), m.size());
    CryptoPP::Poly1305TLS mac(mac_key, 32);
    mac.Update(c.data(), c.size());
    tag.resize(mac.DigestSize());
    mac.Final(tag.data());
}

void xchacha_aead(Bytes &c, byte tag[16], const Bytes &m, const byte key[32], const byte nonce[24])
{
    CryptoPP::XChaCha20Poly1305::Encryption enc;
    enc.SetKeyWithIV(key, 32, nonce, 24);
    c.resize(m.size());
    enc.EncryptAndAuthenticate(c.data(), tag, 16, nonce, 24, nullptr, 0, m.data(), m.size());
}
