// libsodium X25519 APIs: public-key authenticated encryption (crypto_box = X25519 + XSalsa20-Poly1305), sealed boxes
// (anonymous ECIES-style encryption), key exchange (crypto_kx = X25519 + BLAKE2b) and raw X25519 (crypto_scalarmult).
// The curve is fixed by the API (always X25519); there is no string or enum to read. Parity: Python.PyNaClKeyAgreement.json
// labels exactly these libsodium functions algorithm=EC, Curve=X25519.
// Include: everyone includes the umbrella <sodium.h>; per-primitive headers <sodium/crypto_box.h> etc. exist but are rare.
// Expected EncryptionAlgorithm usages:
//   EC | box_roundtrip             | crypto_box_keypair                                  | Curve=X25519
//   EC | box_roundtrip             | crypto_box_easy                                     | Curve=X25519 CryptoFunction=Encrypt
//   EC | box_roundtrip             | crypto_box_open_easy                                | Curve=X25519 CryptoFunction=Decrypt
//   EC | box_precomputed           | crypto_box_seed_keypair                             | Curve=X25519
//   EC | box_precomputed           | crypto_box_beforenm                                 | Curve=X25519 (the X25519 shared-key step)
//   EC | box_precomputed           | crypto_box_easy_afternm / crypto_box_open_easy_afternm | Curve=X25519
//   EC | box_detached              | crypto_box_detached / crypto_box_open_detached      | Curve=X25519
//   EC | box_nacl_legacy           | crypto_box / crypto_box_open                        | Curve=X25519 (NaCl zero-padding API)
//   EC | sealed_box                | crypto_box_seal / crypto_box_seal_open              | Curve=X25519 (anonymous sender, ECIES-style)
//   EC | box_xchacha               | crypto_box_curve25519xchacha20poly1305_keypair / _easy / _seal | Curve=X25519 (not in --enable-minimal builds)
//   EC | box_xsalsa_explicit       | crypto_box_curve25519xsalsa20poly1305_keypair / crypto_box_curve25519xsalsa20poly1305 | Curve=X25519
//   EC | key_exchange              | crypto_kx_keypair / crypto_kx_client_session_keys / crypto_kx_server_session_keys | Curve=X25519
//   EC | raw_x25519                | crypto_scalarmult_base / crypto_scalarmult          | Curve=X25519 (crypto_scalarmult_PRIMITIVE is "curve25519")
//   EC | raw_x25519_explicit       | crypto_scalarmult_curve25519_base / crypto_scalarmult_curve25519 | Curve=X25519
//   EC | SodiumBox::seal           | crypto_box_seal via a function pointer table (kSeal) | Curve=X25519 (identifier reference)
// Expected NOT detected:
//   crypto_box_PUBLICKEYBYTES / crypto_box_SEALBYTES / crypto_box_publickeybytes() | size constants/getters
//   crypto_sign_ed25519_pk_to_curve25519 / _sk_to_curve25519                      | key conversion; the box/scalarmult call that follows is the usage
//   sodium_init / randombytes_buf                                                 | library plumbing

#include <sodium.h>

#include <array>
#include <stdexcept>
#include <vector>

using PublicKey = std::array<unsigned char, crypto_box_PUBLICKEYBYTES>;
using SecretKey = std::array<unsigned char, crypto_box_SECRETKEYBYTES>;

std::vector<unsigned char> box_roundtrip(const unsigned char* msg, size_t len, const PublicKey& recipient_pk) {
    PublicKey sender_pk{};
    SecretKey sender_sk{};
    crypto_box_keypair(sender_pk.data(), sender_sk.data());
    std::array<unsigned char, crypto_box_NONCEBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());
    std::vector<unsigned char> ct(crypto_box_MACBYTES + len);
    crypto_box_easy(ct.data(), msg, len, nonce.data(), recipient_pk.data(), sender_sk.data());
    std::vector<unsigned char> pt(len);
    if (crypto_box_open_easy(pt.data(), ct.data(), ct.size(), nonce.data(), sender_pk.data(), sender_sk.data()) != 0) {
        throw std::runtime_error("forged");
    }
    return ct;
}

std::vector<unsigned char> box_precomputed(const unsigned char seed[crypto_box_SEEDBYTES], const PublicKey& peer_pk,
                                           const unsigned char* msg, size_t len, const unsigned char* nonce) {
    PublicKey pk{};
    SecretKey sk{};
    crypto_box_seed_keypair(pk.data(), sk.data(), seed);
    std::array<unsigned char, crypto_box_BEFORENMBYTES> shared{};
    crypto_box_beforenm(shared.data(), peer_pk.data(), sk.data());
    std::vector<unsigned char> ct(crypto_box_MACBYTES + len);
    crypto_box_easy_afternm(ct.data(), msg, len, nonce, shared.data());
    std::vector<unsigned char> pt(len);
    crypto_box_open_easy_afternm(pt.data(), ct.data(), ct.size(), nonce, shared.data());
    return ct;
}

void box_detached(unsigned char* c, unsigned char* mac, const unsigned char* m, size_t len, const unsigned char* n,
                  const PublicKey& pk, const SecretKey& sk) {
    crypto_box_detached(c, mac, m, len, n, pk.data(), sk.data());
    crypto_box_open_detached(c, c, mac, len, n, pk.data(), sk.data());
}

int box_nacl_legacy(unsigned char* c, const unsigned char* padded_m, size_t len, const unsigned char* n,
                    const PublicKey& pk, const SecretKey& sk) {
    crypto_box(c, padded_m, len, n, pk.data(), sk.data());
    return crypto_box_open(c, c, len, n, pk.data(), sk.data());
}

std::vector<unsigned char> sealed_box(const unsigned char* msg, size_t len, const PublicKey& pk, const SecretKey& sk) {
    std::vector<unsigned char> sealed(crypto_box_SEALBYTES + len);
    crypto_box_seal(sealed.data(), msg, len, pk.data());
    std::vector<unsigned char> opened(len);
    crypto_box_seal_open(opened.data(), sealed.data(), sealed.size(), pk.data(), sk.data());
    return sealed;
}

void box_xchacha(const unsigned char* msg, size_t len, unsigned char* out, const unsigned char* nonce) {
    unsigned char pk[crypto_box_curve25519xchacha20poly1305_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_curve25519xchacha20poly1305_SECRETKEYBYTES];
    crypto_box_curve25519xchacha20poly1305_keypair(pk, sk);
    crypto_box_curve25519xchacha20poly1305_easy(out, msg, len, nonce, pk, sk);
    crypto_box_curve25519xchacha20poly1305_seal(out, msg, len, pk);
}

void box_xsalsa_explicit(unsigned char* c, const unsigned char* padded_m, size_t len, const unsigned char* n) {
    unsigned char pk[crypto_box_curve25519xsalsa20poly1305_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_curve25519xsalsa20poly1305_SECRETKEYBYTES];
    crypto_box_curve25519xsalsa20poly1305_keypair(pk, sk);
    crypto_box_curve25519xsalsa20poly1305(c, padded_m, len, n, pk, sk);
}

struct SessionKeys {
    std::array<unsigned char, crypto_kx_SESSIONKEYBYTES> rx{};
    std::array<unsigned char, crypto_kx_SESSIONKEYBYTES> tx{};
};

SessionKeys key_exchange(const unsigned char server_pk[crypto_kx_PUBLICKEYBYTES], bool is_client) {
    unsigned char pk[crypto_kx_PUBLICKEYBYTES];
    unsigned char sk[crypto_kx_SECRETKEYBYTES];
    crypto_kx_keypair(pk, sk);
    SessionKeys keys;
    if (is_client) {
        crypto_kx_client_session_keys(keys.rx.data(), keys.tx.data(), pk, sk, server_pk);
    } else {
        crypto_kx_server_session_keys(keys.rx.data(), keys.tx.data(), pk, sk, server_pk);
    }
    return keys;
}

void raw_x25519(const unsigned char sk[crypto_scalarmult_SCALARBYTES], const unsigned char peer[crypto_scalarmult_BYTES],
                unsigned char shared[crypto_scalarmult_BYTES]) {
    unsigned char pk[crypto_scalarmult_BYTES];
    crypto_scalarmult_base(pk, sk);
    if (crypto_scalarmult(shared, sk, peer) != 0) {
        throw std::runtime_error("low-order point");
    }
}

void raw_x25519_explicit(const unsigned char* sk, const unsigned char* peer, unsigned char* shared) {
    unsigned char pk[crypto_scalarmult_curve25519_BYTES];
    crypto_scalarmult_curve25519_base(pk, sk);
    crypto_scalarmult_curve25519(shared, sk, peer);
}

void convert_signing_key(const unsigned char ed_pk[crypto_sign_ed25519_PUBLICKEYBYTES],
                         const unsigned char ed_sk[crypto_sign_ed25519_SECRETKEYBYTES], unsigned char x_pk[32],
                         unsigned char x_sk[32]) {
    crypto_sign_ed25519_pk_to_curve25519(x_pk, ed_pk);
    crypto_sign_ed25519_sk_to_curve25519(x_sk, ed_sk);
}

class SodiumBox {
public:
    using SealFn = int (*)(unsigned char*, const unsigned char*, unsigned long long, const unsigned char*);
    static constexpr SealFn kSeal = crypto_box_seal;

    std::vector<unsigned char> seal(const std::vector<unsigned char>& msg, const PublicKey& pk) const {
        std::vector<unsigned char> out(crypto_box_SEALBYTES + msg.size());
        kSeal(out.data(), msg.data(), msg.size(), pk.data());
        return out;
    }
};
