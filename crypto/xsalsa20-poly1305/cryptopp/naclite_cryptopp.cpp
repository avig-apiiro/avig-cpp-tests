// Crypto++ 8.9.0, header cryptopp/naclite.h (Debian: crypto++/naclite.h), namespace CryptoPP::NaCl (since 6.0;
// compiled out when CRYPTOPP_DISABLE_NACL is defined). TweetNaCl-derived free functions with the NaCl padding API
// (ZEROBYTES / BOXZEROBYTES). crypto_secretbox* is XSalsa20-Poly1305; crypto_box* is curve25519xsalsa20poly1305.
// The *_unchecked variants skip the small-order public-key check (interop with old NaCl); same construction.
// Crypto++ has no XSalsa20-Poly1305 class and no string factory for it: these free functions are the only shape.
//
// Expected EncryptionAlgorithm usages:
//   XSalsa20-Poly1305 | secretbox_roundtrip      | CryptoPP::NaCl::crypto_secretbox                       | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | secretbox_roundtrip      | CryptoPP::NaCl::crypto_secretbox_open                  | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | box_roundtrip            | CryptoPP::NaCl::crypto_box                             | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_roundtrip            | CryptoPP::NaCl::crypto_box_open                        | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed          | crypto_box_afternm (namespace alias nacl::)            | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed          | crypto_box_open_afternm (namespace alias nacl::)       | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_legacy_peer          | crypto_box_unchecked (after using namespace CryptoPP::NaCl) | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_legacy_peer          | crypto_box_open_unchecked (unqualified)                | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | NaClChannel::seal        | CryptoPP::NaCl::crypto_secretbox (member function)     | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | NaClChannel::open        | CryptoPP::NaCl::crypto_secretbox_open (member function) | KeyLength=256 CryptoFunction=decrypt
// Expected NOT detected (as XSalsa20-Poly1305; EC X25519 only):
//   CryptoPP::NaCl::crypto_box_keypair / crypto_box_beforenm / crypto_box_beforenm_unchecked | key generation / shared key
// Expected NOT detected:
//   CryptoPP::NaCl::crypto_secretbox_KEYBYTES / crypto_box_ZEROBYTES / crypto_box_NONCEBYTES | size constants

#include <cryptopp/naclite.h>

#include <string>
#include <vector>

using CryptoPP::byte;
using Bytes = std::vector<byte>;

namespace nacl = CryptoPP::NaCl;

int secretbox_roundtrip(const Bytes &padded_m, const byte nonce[CryptoPP::NaCl::crypto_secretbox_NONCEBYTES],
                        const byte key[CryptoPP::NaCl::crypto_secretbox_KEYBYTES])
{
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (CryptoPP::NaCl::crypto_secretbox(c.data(), padded_m.data(), padded_m.size(), nonce, key) != 0)
    {
        return -1;
    }
    return CryptoPP::NaCl::crypto_secretbox_open(back.data(), c.data(), c.size(), nonce, key);
}

int box_roundtrip(const Bytes &padded_m, const byte *nonce)
{
    byte pk[CryptoPP::NaCl::crypto_box_PUBLICKEYBYTES];
    byte sk[CryptoPP::NaCl::crypto_box_SECRETKEYBYTES];
    CryptoPP::NaCl::crypto_box_keypair(pk, sk);
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (CryptoPP::NaCl::crypto_box(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    return CryptoPP::NaCl::crypto_box_open(back.data(), c.data(), c.size(), nonce, pk, sk);
}

int box_precomputed(const Bytes &padded_m, const byte *nonce, const byte *pk, const byte *sk)
{
    byte k[nacl::crypto_box_BEFORENMBYTES];
    if (nacl::crypto_box_beforenm(k, pk, sk) != 0)
    {
        return -1;
    }
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    nacl::crypto_box_afternm(c.data(), padded_m.data(), padded_m.size(), nonce, k);
    return nacl::crypto_box_open_afternm(back.data(), c.data(), c.size(), nonce, k);
}

int box_legacy_peer(const Bytes &padded_m, const byte *nonce, const byte *peer_pk, const byte *sk)
{
    using namespace CryptoPP::NaCl;
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (crypto_box_unchecked(c.data(), padded_m.data(), padded_m.size(), nonce, peer_pk, sk) != 0)
    {
        return -1;
    }
    byte k[crypto_box_BEFORENMBYTES];
    crypto_box_beforenm_unchecked(k, peer_pk, sk);
    return crypto_box_open_unchecked(back.data(), c.data(), c.size(), nonce, peer_pk, sk);
}

class NaClChannel
{
public:
    explicit NaClChannel(const Bytes &key) : key_(key)
    {
    }

    Bytes seal(const Bytes &m, const byte *nonce) const
    {
        Bytes padded(CryptoPP::NaCl::crypto_secretbox_ZEROBYTES, 0);
        padded.insert(padded.end(), m.begin(), m.end());
        Bytes c(padded.size());
        CryptoPP::NaCl::crypto_secretbox(c.data(), padded.data(), padded.size(), nonce, key_.data());
        return c;
    }

    bool open(Bytes &padded_m, const Bytes &c, const byte *nonce) const
    {
        padded_m.resize(c.size());
        return CryptoPP::NaCl::crypto_secretbox_open(padded_m.data(), c.data(), c.size(), nonce, key_.data()) == 0;
    }

private:
    Bytes key_;
};
