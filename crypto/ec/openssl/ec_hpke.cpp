// OpenSSL 3.2+ HPKE (RFC 9180) with a DH-based KEM: hybrid public-key encryption over P-256/P-384/P-521/X25519/X448.
// Parity: Node "@hpke/core" DhkemP256HkdfSha256 / DhkemX25519HkdfSha256 entries and Java KEM "DHKEM" (algorithm=EC).
// The KEM is named by an integer constant in an aggregate (OSSL_HPKE_SUITE{kem_id, kdf_id, aead_id}), by the
// OSSL_HPKE_SUITE_DEFAULT macro (X25519 + HKDF-SHA256 + AES-128-GCM, or P-256 when built with no-ecx), or by a
// comma-separated suite string to OSSL_HPKE_str2suite: "<kem>,<kdf>,<aead>", each part case-insensitive and
// accepted as name, hex or decimal id: kem "P-256"|"0x10"|"16", "P-384"|"0x11"|"17", "P-521"|"0x12"|"18",
// "X25519"|"0x20"|"32", "X448"|"0x21"|"33".
// Expected EncryptionAlgorithm usages:
//   EC | hpke_p256_seal            | OSSL_HPKE_KEM_ID_P256 (in OSSL_HPKE_SUITE)           | Curve=P-256 CryptoFunction=Encrypt
//   EC | hpke_default_suite        | OSSL_HPKE_SUITE_DEFAULT                              | Curve=X25519 (default build) CryptoFunction=Encrypt
//   EC | hpke_from_string          | OSSL_HPKE_str2suite "P-384,hkdf-sha384,aes-256-gcm"  | Curve=P-384
//   EC | hpke_from_string_hex      | OSSL_HPKE_str2suite "0x20,0x1,0x3"                   | Curve=X25519
//   EC | hpke_x448_keygen          | OSSL_HPKE_KEM_ID_X448 + OSSL_HPKE_keygen              | Curve=X448
//   EC | hpke_open                 | OSSL_HPKE_KEM_ID_X25519 + OSSL_HPKE_CTX_new/decap/open | Curve=X25519 CryptoFunction=Decrypt
// Expected NOT detected:
//   OSSL_HPKE_KDF_ID_HKDF_SHA256 / OSSL_HPKE_AEAD_ID_AES_GCM_128 | KDF / AEAD parts of the suite, not EC (AES belongs to the AES label)
//   OSSL_HPKE_CTX_new / OSSL_HPKE_seal alone (hpke_generic)      | suite passed in from caller; KEM not visible

#include <openssl/hpke.h>

#include <vector>

std::vector<unsigned char> hpke_p256_seal(const unsigned char* pub, size_t publen, const unsigned char* msg,
                                          size_t msglen, std::vector<unsigned char>& enc) {
    OSSL_HPKE_SUITE suite = {OSSL_HPKE_KEM_ID_P256, OSSL_HPKE_KDF_ID_HKDF_SHA256, OSSL_HPKE_AEAD_ID_AES_GCM_128};
    OSSL_HPKE_CTX* ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_SENDER, nullptr, nullptr);
    size_t enclen = OSSL_HPKE_get_public_encap_size(suite);
    enc.resize(enclen);
    OSSL_HPKE_encap(ctx, enc.data(), &enclen, pub, publen, nullptr, 0);
    size_t ctlen = OSSL_HPKE_get_ciphertext_size(suite, msglen);
    std::vector<unsigned char> ct(ctlen);
    OSSL_HPKE_seal(ctx, ct.data(), &ctlen, nullptr, 0, msg, msglen);
    OSSL_HPKE_CTX_free(ctx);
    return ct;
}

OSSL_HPKE_CTX* hpke_default_suite() {
    OSSL_HPKE_SUITE suite = OSSL_HPKE_SUITE_DEFAULT;
    return OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_SENDER, nullptr, nullptr);
}

bool hpke_from_string(OSSL_HPKE_SUITE* suite) {
    return OSSL_HPKE_str2suite("P-384,hkdf-sha384,aes-256-gcm", suite) == 1;
}

bool hpke_from_string_hex(OSSL_HPKE_SUITE* suite) {
    return OSSL_HPKE_str2suite("0x20,0x1,0x3", suite) == 1;
}

EVP_PKEY* hpke_x448_keygen(std::vector<unsigned char>& pub) {
    OSSL_HPKE_SUITE suite = {OSSL_HPKE_KEM_ID_X448, OSSL_HPKE_KDF_ID_HKDF_SHA512, OSSL_HPKE_AEAD_ID_CHACHA_POLY1305};
    EVP_PKEY* priv = nullptr;
    size_t publen = 56;
    pub.resize(publen);
    OSSL_HPKE_keygen(suite, pub.data(), &publen, &priv, nullptr, 0, nullptr, nullptr);
    return priv;
}

std::vector<unsigned char> hpke_open(EVP_PKEY* priv, const unsigned char* enc, size_t enclen,
                                     const unsigned char* ct, size_t ctlen) {
    const OSSL_HPKE_SUITE suite = {OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256,
                                   OSSL_HPKE_AEAD_ID_AES_GCM_256};
    OSSL_HPKE_CTX* ctx = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_RECEIVER, nullptr, nullptr);
    OSSL_HPKE_decap(ctx, enc, enclen, priv, nullptr, 0);
    size_t ptlen = ctlen;
    std::vector<unsigned char> pt(ptlen);
    OSSL_HPKE_open(ctx, pt.data(), &ptlen, nullptr, 0, ct, ctlen);
    OSSL_HPKE_CTX_free(ctx);
    pt.resize(ptlen);
    return pt;
}

OSSL_HPKE_CTX* hpke_generic(OSSL_HPKE_SUITE suite) {
    return OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_SENDER, nullptr, nullptr);
}
