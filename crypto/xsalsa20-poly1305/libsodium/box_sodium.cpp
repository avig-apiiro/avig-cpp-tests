// libsodium 1.0.23. crypto_box_* is X25519 key agreement + HSalsa20 key derivation + XSalsa20-Poly1305
// (crypto_box_PRIMITIVE == "curve25519xsalsa20poly1305"). Every box call that encrypts or decrypts runs
// crypto_secretbox_detached / crypto_secretbox_open_detached internally (crypto_box_easy.c), so it is reported as
// XSalsa20-Poly1305 here AND as EC (Curve=X25519) by the EC config (crypto/ec/libsodium/ec_sodium.cpp). Calls that
// only make keys or the shared key (keypair, seed_keypair, beforenm) are EC only. The sealed box (crypto_box_seal*)
// adds an ephemeral X25519 key and a BLAKE2b nonce around crypto_box_easy.
//
// Expected EncryptionAlgorithm usages:
//   XSalsa20-Poly1305 | box_encrypt                | crypto_box_easy                                      | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_decrypt                | crypto_box_open_easy                                 | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_detached_roundtrip     | crypto_box_detached                                  | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_detached_roundtrip     | crypto_box_open_detached                             | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | crypto_box_easy_afternm                              | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | crypto_box_open_easy_afternm                         | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | crypto_box_detached_afternm                          | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_precomputed            | crypto_box_open_detached_afternm                     | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_api               | crypto_box (NaCl padding API)                        | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_api               | crypto_box_open (NaCl padding API)                   | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_api               | crypto_box_afternm                                   | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_nacl_api               | crypto_box_open_afternm                              | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_explicit_primitive     | crypto_box_curve25519xsalsa20poly1305                | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_explicit_primitive     | crypto_box_curve25519xsalsa20poly1305_open           | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_explicit_primitive     | crypto_box_curve25519xsalsa20poly1305_afternm        | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | box_explicit_primitive     | crypto_box_curve25519xsalsa20poly1305_open_afternm   | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | sealed_box                 | crypto_box_seal                                      | KeyLength=256 CryptoFunction=encrypt (+ EC X25519)
//   XSalsa20-Poly1305 | sealed_box                 | crypto_box_seal_open                                 | KeyLength=256 CryptoFunction=decrypt (+ EC X25519)
//   XSalsa20-Poly1305 | Mailbox::send              | crypto_box_easy (in a member function)               | KeyLength=256 (+ EC X25519)
//   XSalsa20-Poly1305 | Mailbox::receive           | crypto_box_open_easy (in a member function)          | KeyLength=256 (+ EC X25519)
//   XSalsa20-Poly1305 | kAnonymousSeal             | crypto_box_seal (function pointer, no call)          | KeyLength=256 (+ EC X25519)
// Expected NOT detected (as XSalsa20-Poly1305; these are EC Curve=X25519 only):
//   crypto_box_keypair / crypto_box_seed_keypair                                         | X25519 key generation, no symmetric encryption
//   crypto_box_curve25519xsalsa20poly1305_keypair / _seed_keypair                        | same, explicit name (contains "xsalsa20poly1305")
//   crypto_box_beforenm / crypto_box_curve25519xsalsa20poly1305_beforenm                 | X25519 + HSalsa20 shared-key derivation, no encryption
// Expected NOT detected:
//   crypto_box_PUBLICKEYBYTES / _NONCEBYTES / _MACBYTES / _SEALBYTES / _BEFORENMBYTES    | size macros only
//   crypto_box_curve25519xsalsa20poly1305_macbytes() / crypto_box_primitive()            | queries only

#include <sodium.h>

#include <array>
#include <optional>
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

struct KeyPair
{
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> pk{};
    std::array<unsigned char, crypto_box_SECRETKEYBYTES> sk{};
};

KeyPair new_key_pair()
{
    KeyPair kp;
    crypto_box_keypair(kp.pk.data(), kp.sk.data());
    return kp;
}

Bytes box_encrypt(const Bytes &m, const unsigned char nonce[crypto_box_NONCEBYTES], const unsigned char *recipient_pk,
                  const unsigned char *sender_sk)
{
    Bytes c(m.size() + crypto_box_MACBYTES);
    if (crypto_box_easy(c.data(), m.data(), m.size(), nonce, recipient_pk, sender_sk) != 0)
    {
        c.clear();
    }
    return c;
}

std::optional<Bytes> box_decrypt(const Bytes &c, const unsigned char *nonce, const unsigned char *sender_pk,
                                 const unsigned char *recipient_sk)
{
    if (c.size() < crypto_box_MACBYTES)
    {
        return std::nullopt;
    }
    Bytes m(c.size() - crypto_box_MACBYTES);
    if (crypto_box_open_easy(m.data(), c.data(), c.size(), nonce, sender_pk, recipient_sk) != 0)
    {
        return std::nullopt;
    }
    return m;
}

bool box_detached_roundtrip(const Bytes &m, const unsigned char *nonce, const KeyPair &alice, const KeyPair &bob)
{
    Bytes c(m.size());
    Bytes back(m.size());
    unsigned char mac[crypto_box_MACBYTES];
    if (crypto_box_detached(c.data(), mac, m.data(), m.size(), nonce, bob.pk.data(), alice.sk.data()) != 0)
    {
        return false;
    }
    return crypto_box_open_detached(back.data(), c.data(), mac, c.size(), nonce, alice.pk.data(), bob.sk.data()) == 0;
}

bool box_precomputed(const Bytes &m, const unsigned char *nonce, const KeyPair &alice, const KeyPair &bob)
{
    unsigned char shared[crypto_box_BEFORENMBYTES];
    if (crypto_box_beforenm(shared, bob.pk.data(), alice.sk.data()) != 0)
    {
        return false;
    }
    Bytes c(m.size() + crypto_box_MACBYTES);
    crypto_box_easy_afternm(c.data(), m.data(), m.size(), nonce, shared);
    Bytes back(m.size());
    if (crypto_box_open_easy_afternm(back.data(), c.data(), c.size(), nonce, shared) != 0)
    {
        return false;
    }
    Bytes dc(m.size());
    unsigned char mac[crypto_box_MACBYTES];
    crypto_box_detached_afternm(dc.data(), mac, m.data(), m.size(), nonce, shared);
    bool ok = crypto_box_open_detached_afternm(back.data(), dc.data(), mac, dc.size(), nonce, shared) == 0;
    sodium_memzero(shared, sizeof shared);
    return ok;
}

int box_nacl_api(const Bytes &padded_m, const unsigned char *nonce, const KeyPair &alice, const KeyPair &bob)
{
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (crypto_box(c.data(), padded_m.data(), padded_m.size(), nonce, bob.pk.data(), alice.sk.data()) != 0)
    {
        return -1;
    }
    if (crypto_box_open(back.data(), c.data(), c.size(), nonce, alice.pk.data(), bob.sk.data()) != 0)
    {
        return -1;
    }
    unsigned char k[crypto_box_BEFORENMBYTES];
    if (crypto_box_beforenm(k, bob.pk.data(), alice.sk.data()) != 0)
    {
        return -1;
    }
    crypto_box_afternm(c.data(), padded_m.data(), padded_m.size(), nonce, k);
    return crypto_box_open_afternm(back.data(), c.data(), c.size(), nonce, k);
}

int box_explicit_primitive(const Bytes &padded_m, const unsigned char *nonce)
{
    unsigned char pk[crypto_box_curve25519xsalsa20poly1305_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_curve25519xsalsa20poly1305_SECRETKEYBYTES];
    unsigned char k[crypto_box_curve25519xsalsa20poly1305_BEFORENMBYTES];
    crypto_box_curve25519xsalsa20poly1305_keypair(pk, sk);
    Bytes c(padded_m.size());
    Bytes back(padded_m.size());
    if (crypto_box_curve25519xsalsa20poly1305(c.data(), padded_m.data(), padded_m.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    if (crypto_box_curve25519xsalsa20poly1305_open(back.data(), c.data(), c.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    if (crypto_box_curve25519xsalsa20poly1305_beforenm(k, pk, sk) != 0)
    {
        return -1;
    }
    crypto_box_curve25519xsalsa20poly1305_afternm(c.data(), padded_m.data(), padded_m.size(), nonce, k);
    return crypto_box_curve25519xsalsa20poly1305_open_afternm(back.data(), c.data(), c.size(), nonce, k);
}

std::optional<Bytes> sealed_box(const Bytes &m, const KeyPair &recipient)
{
    Bytes sealed(m.size() + crypto_box_SEALBYTES);
    crypto_box_seal(sealed.data(), m.data(), m.size(), recipient.pk.data());
    Bytes back(m.size());
    if (crypto_box_seal_open(back.data(), sealed.data(), sealed.size(), recipient.pk.data(), recipient.sk.data()) != 0)
    {
        return std::nullopt;
    }
    return back;
}

class Mailbox
{
public:
    explicit Mailbox(KeyPair self) : self_(std::move(self))
    {
    }

    Bytes send(const std::string &text, const unsigned char *peer_pk) const
    {
        Bytes out(crypto_box_NONCEBYTES + crypto_box_MACBYTES + text.size());
        randombytes_buf(out.data(), crypto_box_NONCEBYTES);
        if (crypto_box_easy(out.data() + crypto_box_NONCEBYTES, reinterpret_cast<const unsigned char *>(text.data()),
                            text.size(), out.data(), peer_pk, self_.sk.data()) != 0)
        {
            out.clear();
        }
        return out;
    }

    std::optional<std::string> receive(const Bytes &in, const unsigned char *peer_pk) const
    {
        if (in.size() < crypto_box_NONCEBYTES + crypto_box_MACBYTES)
        {
            return std::nullopt;
        }
        std::string text(in.size() - crypto_box_NONCEBYTES - crypto_box_MACBYTES, '\0');
        if (crypto_box_open_easy(reinterpret_cast<unsigned char *>(text.data()), in.data() + crypto_box_NONCEBYTES,
                                 in.size() - crypto_box_NONCEBYTES, in.data(), peer_pk, self_.sk.data()) != 0)
        {
            return std::nullopt;
        }
        return text;
    }

private:
    KeyPair self_;
};

using AnonymousSealFn = int (*)(unsigned char *, const unsigned char *, unsigned long long, const unsigned char *);

static const AnonymousSealFn kAnonymousSeal = &crypto_box_seal;

int seal_anonymously(Bytes &out, const Bytes &m, const unsigned char *pk)
{
    out.resize(m.size() + crypto_box_SEALBYTES);
    return kAnonymousSeal(out.data(), m.data(), m.size(), pk);
}

size_t query_sizes_only()
{
    return crypto_box_curve25519xsalsa20poly1305_macbytes() + std::string(crypto_box_primitive()).size();
}
