// OpenSSL false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   EVP_EC_gen / EVP_PKEY_Q_keygen "EC" + EVP_DigestSign (ecdsa_sign_evp)     | ECDSA -> DigitalSignature "Elliptic Curve" label; no key-agreement call in the function
//   ECDSA_do_sign / ECDSA_do_verify / ECDSA_sign / ECDSA_verify (ecdsa_lowlevel) | ECDSA -> DigitalSignature "Elliptic Curve"
//   EVP_PKEY_Q_keygen "ED25519" / EVP_PKEY_CTX_new_id EVP_PKEY_ED448 (eddsa)   | EdDSA -> DigitalSignature "Edwards-curve"
//   EVP_EC_gen + PEM_write_PrivateKey only (bare_ec_keygen)                   | bare EC key generation: the key may back ECDSA, ECDH or ECIES (Java/Node/Kotlin rule)
//   EC_KEY_new_by_curve_name + EC_KEY_generate_key only (bare_ec_key_legacy)  | same, legacy API
//   EVP_PKEY_derive with EVP_PKEY_DH / "DH" / group "ffdhe2048" (ffdh_derive) | finite-field DH -> DH label; set_group_name also takes DH group names
//   EVP_PKEY_CTX_new_from_name "DHX"                                          | X9.42 DH -> DH label
//   EVP_PKEY_Q_keygen "RSA"                                                   | RSA label (variadic arg is size_t bits, not a curve)
//   EVP_PKEY_CTX_new_from_name "X25519MLKEM768" / "SecP256r1MLKEM768"         | hybrid KEM -> Hybrid-ML-KEM label, even though it contains X25519 / P-256
//   EVP_PKEY_CTX_new_from_name "SM2" / EVP_PKEY_SM2                           | SM2 (Chinese EC signature/encryption) has no LIM label today; do not fold into EC silently
//   SSL_CTX_set_cipher_list "ECDHE-ECDSA-AES128-GCM-SHA256"                   | TLS cipher-suite string -> TLS config (TlsCipherList), not an EC usage
//   SSL_CTX_set1_groups_list "X25519:P-256:P-384" / SSL_set1_curves_list       | TLS key-share groups -> TlsGroups property
//   EC_POINT_mul / EC_GROUP_new_by_curve_name alone (raw_point_math)          | generic EC arithmetic, not a named scheme
//   EVP_PKEY_get_base_id(key) == EVP_PKEY_EC in a dispatcher (key_type_name) | key-type test with no key agreement
//   EVP_PKEY_CTX_set_ec_param_enc / OPENSSL_EC_NAMED_CURVE                    | encoding option, not a use

#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include <cstdio>
#include <string>
#include <vector>

std::vector<unsigned char> ecdsa_sign_evp(const unsigned char* msg, size_t msglen) {
    EVP_PKEY* key = EVP_EC_gen("P-256");
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, key);
    size_t siglen = 0;
    EVP_DigestSign(md, nullptr, &siglen, msg, msglen);
    std::vector<unsigned char> sig(siglen);
    EVP_DigestSign(md, sig.data(), &siglen, msg, msglen);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    return sig;
}

bool ecdsa_lowlevel(const unsigned char digest[32]) {
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_secp384r1);
    EC_KEY_generate_key(key);
    ECDSA_SIG* sig = ECDSA_do_sign(digest, 32, key);
    const bool ok = ECDSA_do_verify(digest, 32, sig, key) == 1;
    unsigned char der[128];
    unsigned int derlen = sizeof(der);
    ECDSA_sign(0, digest, 32, der, &derlen, key);
    ECDSA_verify(0, digest, 32, der, static_cast<int>(derlen), key);
    ECDSA_SIG_free(sig);
    EC_KEY_free(key);
    return ok;
}

EVP_PKEY* eddsa() {
    EVP_PKEY* ed25519 = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
    EVP_PKEY_free(ed25519);
    EVP_PKEY* ed448 = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &ed448);
    EVP_PKEY_CTX_free(ctx);
    return ed448;
}

void bare_ec_keygen(FILE* out) {
    EVP_PKEY* key = EVP_EC_gen("secp384r1");
    PEM_write_PrivateKey(out, key, nullptr, nullptr, 0, nullptr, nullptr);
    EVP_PKEY_free(key);
}

EC_KEY* bare_ec_key_legacy() {
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(key);
    return key;
}

std::vector<unsigned char> ffdh_derive(EVP_PKEY* peer) {
    EVP_PKEY* own = nullptr;
    EVP_PKEY_CTX* gen = EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr);
    EVP_PKEY_keygen_init(gen);
    EVP_PKEY_CTX_set_group_name(gen, "ffdhe2048");
    EVP_PKEY_generate(gen, &own);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own, nullptr);
    size_t len = 0;
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);
    EVP_PKEY_derive(ctx, nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx, secret.data(), &len);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_CTX_free(gen);
    EVP_PKEY_free(own);
    return secret;
}

EVP_PKEY_CTX* ffdh_by_id_and_dhx() {
    EVP_PKEY_CTX* dh = EVP_PKEY_CTX_new_id(EVP_PKEY_DH, nullptr);
    EVP_PKEY_CTX_free(dh);
    return EVP_PKEY_CTX_new_from_name(nullptr, "DHX", nullptr);
}

EVP_PKEY* rsa_keygen() {
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(3072));
}

EVP_PKEY_CTX* hybrid_kems() {
    EVP_PKEY_CTX* p256 = EVP_PKEY_CTX_new_from_name(nullptr, "SecP256r1MLKEM768", nullptr);
    EVP_PKEY_CTX_free(p256);
    return EVP_PKEY_CTX_new_from_name(nullptr, "X25519MLKEM768", nullptr);
}

EVP_PKEY_CTX* sm2() {
    EVP_PKEY_CTX* by_id = EVP_PKEY_CTX_new_id(EVP_PKEY_SM2, nullptr);
    EVP_PKEY_CTX_free(by_id);
    return EVP_PKEY_CTX_new_from_name(nullptr, "SM2", nullptr);
}

void tls_strings(SSL_CTX* ctx, SSL* ssl) {
    SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305");
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384");
    SSL_set1_curves_list(ssl, "prime256v1");
}

bool raw_point_math(const BIGNUM* scalar) {
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT* point = EC_POINT_new(group);
    const bool ok = EC_POINT_mul(group, point, scalar, nullptr, nullptr, nullptr) == 1;
    EC_POINT_free(point);
    EC_GROUP_free(group);
    return ok;
}

std::string key_type_name(const EVP_PKEY* key) {
    if (EVP_PKEY_get_base_id(key) == EVP_PKEY_EC) {
        return "ec";
    }
    return "other";
}

void param_encoding(EVP_PKEY_CTX* ctx) {
    EVP_PKEY_CTX_set_ec_param_enc(ctx, OPENSSL_EC_NAMED_CURVE);
}
