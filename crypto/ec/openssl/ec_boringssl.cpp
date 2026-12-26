// BoringSSL-only EC key-agreement / HPKE / ECDSA shapes (Chromium, gRPC, Envoy, Android, Cloudflare). BoringSSL ships its own
// <openssl/*.h> under the same include paths, so LIM sees the same imports as OpenSSL; only the symbol names differ.
// Build against BoringSSL headers (not OpenSSL).
// Expected EncryptionAlgorithm usages:
//   EC | x25519_direct             | X25519_keypair                                      | Curve=X25519
//   EC | x25519_direct             | X25519                                              | Curve=X25519 (the call named exactly "X25519")
//   EC | x25519_public             | X25519_public_from_private                          | Curve=X25519
//   EC | ecdh_fips                 | ECDH_compute_key_fips                               | Curve=P-256 (EC_group_p256 + EC_KEY_set_group in same function; also bare EC keygen)
//   EC | ecdh_classic              | ECDH_compute_key                                    | Curve=prime256v1 via NID_X9_62_prime256v1
//   EC | evp_alg_x25519            | EVP_pkey_x25519 (EVP_PKEY_ALG getter) + EVP_PKEY_derive | Curve=X25519
//   EC | evp_alg_p384_derive       | EVP_pkey_ec_p384                                    | Curve=P-384 CryptoFunction=keygen,keyagree (EVP_pkey_ec_p* is EC on its own)
//   EC | ecdsa_p256_bssl           | EVP_pkey_ec_p256 (EVP_PKEY_generate_from_alg)       | Curve=P-256 CryptoFunction=keygen
//   EC | ecdsa_lowlevel_bssl       | EC_KEY_new_by_curve_name NID_secp384r1 / EC_KEY_generate_key | Curve=secp384r1 CryptoFunction=keygen
//   EC | ecdsa_lowlevel_bssl       | ECDSA_sign / ECDSA_sign_p1363 / ECDSA_do_sign       | Curve=secp384r1 CryptoFunction=sign
//   EC | ecdsa_lowlevel_bssl       | ECDSA_verify / ECDSA_verify_p1363                   | Curve=secp384r1 CryptoFunction=verify
//   EC | hpke_x25519_sender        | EVP_hpke_x25519_hkdf_sha256                         | Curve=X25519 CryptoFunction=Encrypt
//   EC | hpke_p256_recipient_key   | EVP_hpke_p256_hkdf_sha256                           | Curve=P-256
//   EC | hpke_p384_key             | EVP_hpke_p384_hkdf_sha384                           | Curve=P-384
// Expected NOT detected:
//   EVP_hpke_xwing / EVP_hpke_mlkem768 / EVP_hpke_mlkem1024 | X-Wing is X25519+ML-KEM-768 -> Hybrid-ML-KEM label; ML-KEM -> ML-KEM label
//   EVP_hpke_hkdf_sha256 / EVP_hpke_aes_128_gcm               | HPKE KDF / AEAD getters, not EC
//   EVP_pkey_ed25519                                          | Ed25519 -> DigitalSignature "Edwards-curve", not EC

#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/nid.h>

#include <vector>

void x25519_direct(const uint8_t peer_public[32], uint8_t shared[32]) {
    uint8_t own_public[32];
    uint8_t own_private[32];
    X25519_keypair(own_public, own_private);
    X25519(shared, own_private, peer_public);
}

void x25519_public(const uint8_t priv[32], uint8_t pub[32]) {
    X25519_public_from_private(pub, priv);
}

bool ecdh_fips(const EC_POINT* peer, uint8_t out[32]) {
    EC_KEY* key = EC_KEY_new();
    EC_KEY_set_group(key, EC_group_p256());
    EC_KEY_generate_key(key);
    const int ok = ECDH_compute_key_fips(out, 32, peer, key);
    EC_KEY_free(key);
    return ok == 1;
}

int ecdh_classic(const EC_POINT* peer, uint8_t out[32]) {
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(key);
    const int len = ECDH_compute_key(out, 32, peer, key, nullptr);
    EC_KEY_free(key);
    return len;
}

std::vector<uint8_t> evp_alg_x25519(const uint8_t priv[32], EVP_PKEY* peer) {
    EVP_PKEY* own = EVP_PKEY_from_raw_private_key(EVP_pkey_x25519(), priv, 32);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own, nullptr);
    size_t len = 32;
    std::vector<uint8_t> secret(len);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);
    EVP_PKEY_derive(ctx, secret.data(), &len);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(own);
    return secret;
}

std::vector<uint8_t> evp_alg_p384_derive(EVP_PKEY* peer) {
    EVP_PKEY* own = EVP_PKEY_generate_from_alg(EVP_pkey_ec_p384());
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own, nullptr);
    size_t len = 48;
    std::vector<uint8_t> secret(len);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);
    EVP_PKEY_derive(ctx, secret.data(), &len);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(own);
    return secret;
}

std::vector<uint8_t> hpke_x25519_sender(const uint8_t* recipient_pub, size_t recipient_pub_len, const uint8_t* msg,
                                        size_t msg_len, std::vector<uint8_t>& enc) {
    bssl::ScopedEVP_HPKE_CTX ctx;
    enc.resize(EVP_HPKE_MAX_ENC_LENGTH);
    size_t enc_len = 0;
    EVP_HPKE_CTX_setup_sender(ctx.get(), enc.data(), &enc_len, enc.size(), EVP_hpke_x25519_hkdf_sha256(),
                              EVP_hpke_hkdf_sha256(), EVP_hpke_aes_128_gcm(), recipient_pub, recipient_pub_len,
                              nullptr, 0);
    enc.resize(enc_len);
    std::vector<uint8_t> ct(msg_len + EVP_HPKE_CTX_max_overhead(ctx.get()));
    size_t ct_len = 0;
    EVP_HPKE_CTX_seal(ctx.get(), ct.data(), &ct_len, ct.size(), msg, msg_len, nullptr, 0);
    ct.resize(ct_len);
    return ct;
}

bool hpke_p256_recipient_key(bssl::ScopedEVP_HPKE_KEY& key) {
    return EVP_HPKE_KEY_generate(key.get(), EVP_hpke_p256_hkdf_sha256()) == 1;
}

const EVP_HPKE_KEM* hpke_p384_key() {
    auto kem = EVP_hpke_p384_hkdf_sha384();
    return kem;
}

EVP_PKEY* ecdsa_p256_bssl() {
    return EVP_PKEY_generate_from_alg(EVP_pkey_ec_p256());
}

bool ecdsa_lowlevel_bssl(const uint8_t digest[32]) {
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_secp384r1);
    EC_KEY_generate_key(key);
    std::vector<uint8_t> der(ECDSA_size(key));
    unsigned int der_len = 0;
    ECDSA_sign(0, digest, 32, der.data(), &der_len, key);
    bool ok = ECDSA_verify(0, digest, 32, der.data(), der_len, key) == 1;
    std::vector<uint8_t> raw(ECDSA_size_p1363(key));
    size_t raw_len = 0;
    ECDSA_sign_p1363(digest, 32, raw.data(), &raw_len, raw.size(), key);
    ok = ok && ECDSA_verify_p1363(digest, 32, raw.data(), raw_len, key) == 1;
    ECDSA_SIG* sig = ECDSA_do_sign(digest, 32, key);
    ECDSA_SIG_free(sig);
    EC_KEY_free(key);
    return ok;
}

const EVP_HPKE_KEM* not_ec_hpke_xwing() {
    return EVP_hpke_xwing();
}
