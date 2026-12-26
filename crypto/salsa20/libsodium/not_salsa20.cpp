// libsodium 1.0.23. Salsa20-family symbols that must NOT get the Salsa20 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label Salsa20)
// Expected NOT detected:
//   crypto_secretbox_easy / _open_easy / _detached / _keygen          | XSalsa20-Poly1305 secretbox: an AEAD construction, not the bare stream cipher; XSalsa20-Poly1305 label (crypto/xsalsa20-poly1305)
//   crypto_secretbox_xsalsa20poly1305 / _open / _keygen               | same construction under its explicit name; contains "xsalsa20" as a substring
//   crypto_secretbox / crypto_secretbox_open (NaCl legacy)            | same construction
//   crypto_box_easy / crypto_box_beforenm / crypto_box_easy_afternm   | X25519 + XSalsa20-Poly1305 box: XSalsa20-Poly1305 + EC (keypair/beforenm EC only), see crypto/xsalsa20-poly1305
//   crypto_box_curve25519xsalsa20poly1305_keypair / _beforenm         | same, explicit name; contains "xsalsa20"
//   crypto_box_seal                                                    | sealed box (X25519 + XSalsa20-Poly1305): XSalsa20-Poly1305 + EC
//   crypto_pwhash_scryptsalsa208sha256 / _str / _str_verify / _ll     | scrypt password hashing; uses Salsa20/8 internally, a KDF not encryption; contains "salsa208"
//   crypto_core_salsa20 / crypto_core_salsa2012 / crypto_core_salsa208 | raw Salsa20 core (hash) function, building block, not a cipher use (open decision in RESEARCH.md)
//   crypto_core_hsalsa20                                               | HSalsa20 subkey derivation core
//   crypto_stream_chacha20_xor / crypto_stream_xchacha20_xor           | ChaCha20 family, different algorithm
//   crypto_stream_primitive()                                          | returns the name "xsalsa20", no use
//   crypto_stream_xsalsa20_KEYBYTES / crypto_stream_salsa20_keybytes() | size constants and queries only

#include <sodium.h>

#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes secretbox_seal(const Bytes &m, const unsigned char nonce[crypto_secretbox_NONCEBYTES], const unsigned char key[crypto_secretbox_KEYBYTES])
{
    Bytes c(m.size() + crypto_secretbox_MACBYTES);
    crypto_secretbox_easy(c.data(), m.data(), m.size(), nonce, key);
    return c;
}

bool secretbox_open(Bytes &m, const Bytes &c, const unsigned char *nonce, const unsigned char *key)
{
    m.resize(c.size() - crypto_secretbox_MACBYTES);
    return crypto_secretbox_open_easy(m.data(), c.data(), c.size(), nonce, key) == 0;
}

void secretbox_detached(Bytes &c, unsigned char mac[crypto_secretbox_MACBYTES], const Bytes &m, const unsigned char *nonce,
                        const unsigned char *key)
{
    c.resize(m.size());
    crypto_secretbox_detached(c.data(), mac, m.data(), m.size(), nonce, key);
}

void secretbox_keygen(unsigned char k[crypto_secretbox_KEYBYTES])
{
    crypto_secretbox_keygen(k);
    crypto_secretbox_xsalsa20poly1305_keygen(k);
}

int secretbox_nacl_legacy(Bytes &c, const Bytes &padded_m, const unsigned char *nonce, const unsigned char *key)
{
    c.resize(padded_m.size());
    int rc = crypto_secretbox(c.data(), padded_m.data(), padded_m.size(), nonce, key);
    if (rc != 0)
    {
        return rc;
    }
    Bytes back(c.size());
    rc = crypto_secretbox_open(back.data(), c.data(), c.size(), nonce, key);
    if (rc != 0)
    {
        return rc;
    }
    return crypto_secretbox_xsalsa20poly1305(c.data(), padded_m.data(), padded_m.size(), nonce, key);
}

int box_traps(const Bytes &m, const unsigned char *nonce)
{
    unsigned char pk[crypto_box_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_SECRETKEYBYTES];
    unsigned char shared[crypto_box_BEFORENMBYTES];
    crypto_box_keypair(pk, sk);
    crypto_box_curve25519xsalsa20poly1305_keypair(pk, sk);
    Bytes c(m.size() + crypto_box_MACBYTES);
    if (crypto_box_easy(c.data(), m.data(), m.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    if (crypto_box_beforenm(shared, pk, sk) != 0)
    {
        return -1;
    }
    if (crypto_box_curve25519xsalsa20poly1305_beforenm(shared, pk, sk) != 0)
    {
        return -1;
    }
    crypto_box_easy_afternm(c.data(), m.data(), m.size(), nonce, shared);
    Bytes sealed(m.size() + crypto_box_SEALBYTES);
    return crypto_box_seal(sealed.data(), m.data(), m.size(), pk);
}

bool scrypt_traps(const std::string &password, const unsigned char salt[crypto_pwhash_scryptsalsa208sha256_SALTBYTES])
{
    unsigned char key[32];
    if (crypto_pwhash_scryptsalsa208sha256(key, sizeof key, password.data(), password.size(), salt,
                                           crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE,
                                           crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE) != 0)
    {
        return false;
    }
    char hashed[crypto_pwhash_scryptsalsa208sha256_STRBYTES];
    if (crypto_pwhash_scryptsalsa208sha256_str(hashed, password.data(), password.size(),
                                               crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE,
                                               crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE) != 0)
    {
        return false;
    }
    uint8_t raw[64];
    if (crypto_pwhash_scryptsalsa208sha256_ll(reinterpret_cast<const uint8_t *>(password.data()), password.size(), salt, 32,
                                          16384, 8, 1, raw, sizeof raw) != 0)
    {
        return false;
    }
    return crypto_pwhash_scryptsalsa208sha256_str_verify(hashed, password.data(), password.size()) == 0;
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

void core_traps(unsigned char out[64], const unsigned char in[16], const unsigned char k[32], const unsigned char c[16])
{
    crypto_core_salsa20(out, in, k, c);
    crypto_core_salsa2012(out, in, k, c);
    crypto_core_salsa208(out, in, k, c);
    crypto_core_hsalsa20(out, in, k, c);
}

#pragma GCC diagnostic pop

void chacha_traps(Bytes &out, const Bytes &m, const unsigned char *nonce, const unsigned char *key)
{
    out.resize(m.size());
    crypto_stream_chacha20_xor(out.data(), m.data(), m.size(), nonce, key);
    crypto_stream_xchacha20_xor(out.data(), m.data(), m.size(), nonce, key);
}

std::string size_queries()
{
    std::string primitive = crypto_stream_primitive();
    size_t total = crypto_stream_salsa20_keybytes() + crypto_stream_xsalsa20_KEYBYTES + crypto_stream_xsalsa20_noncebytes();
    return primitive + std::to_string(total);
}
