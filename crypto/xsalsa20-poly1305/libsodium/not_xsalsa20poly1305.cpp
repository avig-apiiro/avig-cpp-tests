// libsodium 1.0.23. Neighbours of secretbox/box that must NOT get the XSalsa20-Poly1305 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label XSalsa20-Poly1305)
// Expected NOT detected:
//   crypto_secretbox_xchacha20poly1305_easy / _open_easy / _detached / _open_detached | XChaCha20-Poly1305 secretbox: ChaCha20-Poly1305 label (crypto/chacha20-poly1305)
//   crypto_box_curve25519xchacha20poly1305_easy / _open_easy / _seal / _seal_open     | XChaCha20-Poly1305 box: ChaCha20-Poly1305 (+ EC X25519)
//   crypto_secretstream_xchacha20poly1305_init_push / _push                           | secretstream is XChaCha20-Poly1305: ChaCha20-Poly1305
//   crypto_aead_xchacha20poly1305_ietf_encrypt                                        | ChaCha20-Poly1305
//   crypto_stream_xsalsa20_xor / crypto_stream_xor / crypto_stream_xsalsa20_keygen     | bare XSalsa20 stream, no MAC: Salsa20 label (crypto/salsa20)
//   crypto_onetimeauth_poly1305 / crypto_onetimeauth / crypto_onetimeauth_verify      | bare Poly1305 one-time MAC, no cipher
//   crypto_core_hsalsa20                                                              | HSalsa20 core (subkey derivation), building block
//   crypto_box_seed_keypair / crypto_box_curve25519xsalsa20poly1305_seed_keypair      | X25519 key generation: EC only
//   crypto_kx_client_session_keys                                                     | X25519 + BLAKE2b key exchange: EC only
//   crypto_pwhash_scryptsalsa208sha256                                                | scrypt password hash (Salsa20/8 core), contains "salsa"
//   crypto_aead_aes256gcm_encrypt                                                     | AES-GCM
//   crypto_secretbox_xchacha20poly1305_MACBYTES / crypto_secretbox_primitive()        | constants and name queries

#include <sodium.h>

#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes xchacha_secretbox(const Bytes &m, const unsigned char *nonce, const unsigned char *key)
{
    Bytes c(m.size() + crypto_secretbox_xchacha20poly1305_MACBYTES);
    crypto_secretbox_xchacha20poly1305_easy(c.data(), m.data(), m.size(), nonce, key);
    Bytes back(m.size());
    bool ok = crypto_secretbox_xchacha20poly1305_open_easy(back.data(), c.data(), c.size(), nonce, key) == 0;
    unsigned char mac[crypto_secretbox_xchacha20poly1305_MACBYTES];
    Bytes dc(m.size());
    crypto_secretbox_xchacha20poly1305_detached(dc.data(), mac, m.data(), m.size(), nonce, key);
    ok = ok && crypto_secretbox_xchacha20poly1305_open_detached(back.data(), dc.data(), mac, dc.size(), nonce, key) == 0;
    return ok ? c : Bytes{};
}

int xchacha_box(const Bytes &m, const unsigned char *nonce, const unsigned char *pk, const unsigned char *sk)
{
    Bytes c(m.size() + crypto_box_curve25519xchacha20poly1305_MACBYTES);
    Bytes back(m.size());
    if (crypto_box_curve25519xchacha20poly1305_easy(c.data(), m.data(), m.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    if (crypto_box_curve25519xchacha20poly1305_open_easy(back.data(), c.data(), c.size(), nonce, pk, sk) != 0)
    {
        return -1;
    }
    Bytes sealed(m.size() + crypto_box_curve25519xchacha20poly1305_SEALBYTES);
    crypto_box_curve25519xchacha20poly1305_seal(sealed.data(), m.data(), m.size(), pk);
    return crypto_box_curve25519xchacha20poly1305_seal_open(back.data(), sealed.data(), sealed.size(), pk, sk);
}

void secretstream_push(const Bytes &m, const unsigned char *key, Bytes &out)
{
    crypto_secretstream_xchacha20poly1305_state st;
    unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    crypto_secretstream_xchacha20poly1305_init_push(&st, header, key);
    out.resize(m.size() + crypto_secretstream_xchacha20poly1305_ABYTES);
    crypto_secretstream_xchacha20poly1305_push(&st, out.data(), nullptr, m.data(), m.size(), nullptr, 0,
                                               crypto_secretstream_xchacha20poly1305_TAG_FINAL);
}

void xchacha_aead(Bytes &c, const Bytes &m, const unsigned char *nonce, const unsigned char *key)
{
    c.resize(m.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long clen = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(c.data(), &clen, m.data(), m.size(), nullptr, 0, nullptr, nonce, key);
}

void bare_xsalsa20_stream(Bytes &c, const Bytes &m, const unsigned char *nonce, unsigned char *key)
{
    crypto_stream_xsalsa20_keygen(key);
    c.resize(m.size());
    crypto_stream_xsalsa20_xor(c.data(), m.data(), m.size(), nonce, key);
    crypto_stream_xor(c.data(), m.data(), m.size(), nonce, key);
}

bool bare_poly1305(const Bytes &m, const unsigned char *key)
{
    unsigned char tag[crypto_onetimeauth_poly1305_BYTES];
    crypto_onetimeauth_poly1305(tag, m.data(), m.size(), key);
    crypto_onetimeauth(tag, m.data(), m.size(), key);
    return crypto_onetimeauth_verify(tag, m.data(), m.size(), key) == 0;
}

void hsalsa20_core(unsigned char out[crypto_core_hsalsa20_OUTPUTBYTES], const unsigned char *in, const unsigned char *k)
{
    crypto_core_hsalsa20(out, in, k, nullptr);
}

int box_key_agreement_only(const unsigned char *seed)
{
    unsigned char pk[crypto_box_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_SECRETKEYBYTES];
    crypto_box_seed_keypair(pk, sk, seed);
    crypto_box_curve25519xsalsa20poly1305_seed_keypair(pk, sk, seed);
    unsigned char rx[crypto_kx_SESSIONKEYBYTES];
    unsigned char tx[crypto_kx_SESSIONKEYBYTES];
    return crypto_kx_client_session_keys(rx, tx, pk, sk, pk);
}

int scrypt_hash(char out[crypto_pwhash_scryptsalsa208sha256_STRBYTES], const std::string &password)
{
    return crypto_pwhash_scryptsalsa208sha256_str(out, password.data(), password.size(),
                                                  crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE,
                                                  crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE);
}

void aes_gcm(Bytes &c, const Bytes &m, const unsigned char *nonce, const unsigned char *key)
{
    c.resize(m.size() + crypto_aead_aes256gcm_ABYTES);
    unsigned long long clen = 0;
    crypto_aead_aes256gcm_encrypt(c.data(), &clen, m.data(), m.size(), nullptr, 0, nullptr, nonce, key);
}

std::string names_only()
{
    return std::string(crypto_secretbox_primitive()) + std::to_string(crypto_secretbox_xchacha20poly1305_MACBYTES);
}
