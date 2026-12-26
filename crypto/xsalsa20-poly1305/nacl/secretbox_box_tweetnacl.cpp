// TweetNaCl 20140427 (tweetnacl.h), the C API of NaCl. Every name is a macro chain:
//   crypto_secretbox -> crypto_secretbox_xsalsa20poly1305 -> crypto_secretbox_xsalsa20poly1305_tweet
//   crypto_box       -> crypto_box_curve25519xsalsa20poly1305 -> crypto_box_curve25519xsalsa20poly1305_tweet
// Source code shows the unexpanded name (the extractor sees what is written). The _tweet spellings appear only when
// called directly. Original NaCl uses the same C names (with _ref/_ref2 instead of _tweet). TweetNaCl has only the NaCl
// padding API (ZEROBYTES / BOXZEROBYTES), no _easy / _detached / seal.
//
// Expected EncryptionAlgorithm usages:
//   XSalsa20-Poly1305 | nacl_secretbox_roundtrip | crypto_secretbox                                  | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | nacl_secretbox_roundtrip | crypto_secretbox_open                             | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | nacl_box_roundtrip       | crypto_box                                        | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | nacl_box_roundtrip       | crypto_box_open                                   | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | nacl_box_precomputed     | crypto_box_afternm                                | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | nacl_box_precomputed     | crypto_box_open_afternm                           | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | explicit_names           | crypto_secretbox_xsalsa20poly1305                 | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | explicit_names           | crypto_secretbox_xsalsa20poly1305_open            | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | explicit_names           | crypto_box_curve25519xsalsa20poly1305             | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | explicit_names           | crypto_box_curve25519xsalsa20poly1305_open        | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | tweet_names              | crypto_secretbox_xsalsa20poly1305_tweet           | KeyLength=256 CryptoFunction=encrypt
//   XSalsa20-Poly1305 | tweet_names              | crypto_secretbox_xsalsa20poly1305_tweet_open      | KeyLength=256 CryptoFunction=decrypt
//   XSalsa20-Poly1305 | tweet_names              | crypto_box_curve25519xsalsa20poly1305_tweet       | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | tweet_names              | crypto_box_curve25519xsalsa20poly1305_tweet_afternm | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
// Expected NOT detected (as XSalsa20-Poly1305; EC X25519 only):
//   crypto_box_keypair / crypto_box_beforenm (used in nacl_box_precomputed) | key generation / shared-key derivation
// Expected NOT detected:
//   crypto_secretbox_ZEROBYTES / crypto_box_BOXZEROBYTES / crypto_box_NONCEBYTES | size macros

#include "tweetnacl.h"

#include <vector>

using Bytes = std::vector<unsigned char>;

int nacl_secretbox_roundtrip(const Bytes &padded_m, const unsigned char nonce[crypto_secretbox_NONCEBYTES],
                             const unsigned char key[crypto_secretbox_KEYBYTES])
{
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (crypto_secretbox(c.data(), padded_m.data(), padded_m.size(), nonce, key) != 0)
    {
        return -1;
    }
    return crypto_secretbox_open(back.data(), c.data(), c.size(), nonce, key);
}

int nacl_box_roundtrip(const Bytes &padded_m, const unsigned char *nonce)
{
    unsigned char pk[crypto_box_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_SECRETKEYBYTES];
    crypto_box_keypair(pk, sk);
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (crypto_box(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    return crypto_box_open(back.data(), c.data(), c.size(), nonce, pk, sk);
}

int nacl_box_precomputed(const Bytes &padded_m, const unsigned char *nonce, const unsigned char *pk,
                         const unsigned char *sk)
{
    unsigned char k[crypto_box_BEFORENMBYTES];
    crypto_box_beforenm(k, pk, sk);
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    crypto_box_afternm(c.data(), padded_m.data(), padded_m.size(), nonce, k);
    return crypto_box_open_afternm(back.data(), c.data(), c.size(), nonce, k);
}

int explicit_names(const Bytes &padded_m, const unsigned char *nonce, const unsigned char *key, const unsigned char *pk,
                   const unsigned char *sk)
{
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    crypto_secretbox_xsalsa20poly1305(c.data(), padded_m.data(), padded_m.size(), nonce, key);
    if (crypto_secretbox_xsalsa20poly1305_open(back.data(), c.data(), c.size(), nonce, key) != 0)
    {
        return -1;
    }
    crypto_box_curve25519xsalsa20poly1305(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk);
    return crypto_box_curve25519xsalsa20poly1305_open(back.data(), c.data(), c.size(), nonce, pk, sk);
}

int tweet_names(const Bytes &padded_m, const unsigned char *nonce, const unsigned char *key, const unsigned char *pk,
                const unsigned char *sk, const unsigned char *shared)
{
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    crypto_secretbox_xsalsa20poly1305_tweet(c.data(), padded_m.data(), padded_m.size(), nonce, key);
    if (crypto_secretbox_xsalsa20poly1305_tweet_open(back.data(), c.data(), c.size(), nonce, key) != 0)
    {
        return -1;
    }
    crypto_box_curve25519xsalsa20poly1305_tweet(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk);
    return crypto_box_curve25519xsalsa20poly1305_tweet_afternm(c.data(), padded_m.data(), padded_m.size(), nonce,
                                                                shared);
}
