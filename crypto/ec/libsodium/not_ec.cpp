// libsodium false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   crypto_secretbox_easy / crypto_secretbox_open_easy      | symmetric XSalsa20-Poly1305 (Salsa20 label) - "box" substring, no public key
//   crypto_sign_keypair / crypto_sign_detached / crypto_sign_verify_detached | Ed25519 signatures -> DigitalSignature "Edwards-curve"
//   crypto_sign_ed25519_keypair                             | Ed25519 -> DigitalSignature "Edwards-curve"
//   crypto_scalarmult_ed25519 / crypto_scalarmult_ed25519_base | raw Edwards25519 group arithmetic (protocol building block, no LIM label)
//   crypto_scalarmult_ristretto255 / _base                  | Ristretto255 group arithmetic (no LIM label; PyNaCl config does not list it)
//   crypto_core_ed25519_add                                 | group arithmetic
//   crypto_box_publickeybytes() / crypto_box_primitive()    | size/name getters, no operation
//   crypto_kx_PUBLICKEYBYTES                                | size constant
//   crypto_aead_xchacha20poly1305_ietf_encrypt              | XChaCha20-Poly1305 label

#include <sodium.h>

#include <cstddef>

void secretbox(unsigned char* c, const unsigned char* m, size_t len, const unsigned char* n, const unsigned char* k) {
    crypto_secretbox_easy(c, m, len, n, k);
    crypto_secretbox_open_easy(c, c, len + crypto_secretbox_MACBYTES, n, k);
}

void ed25519_signatures(const unsigned char* m, size_t len) {
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char sk[crypto_sign_SECRETKEYBYTES];
    crypto_sign_keypair(pk, sk);
    unsigned char sig[crypto_sign_BYTES];
    crypto_sign_detached(sig, nullptr, m, len, sk);
    crypto_sign_verify_detached(sig, m, len, pk);
    crypto_sign_ed25519_keypair(pk, sk);
}

void group_arithmetic(const unsigned char* n, const unsigned char* p, unsigned char* q) {
    crypto_scalarmult_ed25519(q, n, p);
    crypto_scalarmult_ed25519_base(q, n);
    crypto_scalarmult_ristretto255(q, n, p);
    crypto_scalarmult_ristretto255_base(q, n);
    crypto_core_ed25519_add(q, p, p);
}

size_t sizes() {
    return crypto_box_publickeybytes() + crypto_kx_PUBLICKEYBYTES + (crypto_box_primitive() != nullptr ? 1 : 0);
}

void aead(unsigned char* c, const unsigned char* m, size_t len, const unsigned char* npub, const unsigned char* k) {
    unsigned long long clen = 0;
    crypto_aead_xchacha20poly1305_ietf_encrypt(c, &clen, m, len, nullptr, 0, nullptr, npub, k);
}
