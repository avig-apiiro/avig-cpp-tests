// OpenSSL false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   EVP_PKEY_Q_keygen "ED25519" / EVP_PKEY_CTX_new_id EVP_PKEY_ED448 (eddsa)   | EdDSA -> DigitalSignature "Edwards-curve"
//   EVP_PKEY_derive with EVP_PKEY_DH / "DH" / group "ffdhe2048" (ffdh_derive) | finite-field DH -> DH label; set_group_name also takes DH group names
//   EVP_PKEY_CTX_new_from_name "DHX"                                          | X9.42 DH -> DH label
//   EVP_PKEY_Q_keygen "RSA"                                                   | RSA label (variadic arg is size_t bits, not a curve)
//   EVP_PKEY_CTX_new_from_name "X25519MLKEM768" / "SecP256r1MLKEM768"         | hybrid KEM -> Hybrid-ML-KEM label, even though it contains X25519 / P-256
//   EVP_PKEY_CTX_new_from_name "SM2" / EVP_PKEY_SM2                           | SM2 (Chinese EC signature/encryption) has no LIM label today; do not fold into EC silently
//   SSL_CTX_set_cipher_list "ECDHE-ECDSA-AES128-GCM-SHA256"                   | TLS cipher-suite string -> TLS config (TlsCipherList), not an EC usage
//   SSL_CTX_set1_groups_list "X25519:P-256:P-384" / SSL_set1_curves_list       | TLS key-share groups -> TlsGroups property
//   SSL_CTX_set1_sigalgs_list "ECDSA+SHA256:ed25519"                           | TLS signature-algorithm list, not an ECDSA usage ("ECDSA" substring)
//   EC_POINT_mul / EC_GROUP_new_by_curve_name alone (raw_point_math)          | curve object + point arithmetic, no EC key is created
//   EVP_PKEY_is_a(key, "EC") / EVP_PKEY_get1_EC_KEY in a dispatcher (key_type_name) | key-type test / accessor on a caller key, no keygen/sign/agreement
//   EVP_PKEY_get_base_id(key) == EVP_PKEY_EC (key_type_name)                 | EVP_PKEY_EC in a comparison, not a key-type argument of a keygen/ctx call
//   EVP_PKEY_CTX_set_ec_param_enc / OPENSSL_EC_NAMED_CURVE                    | encoding option, not a use

#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>

#include <string>
#include <vector>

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
    SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA256:ed25519");
}

bool raw_point_math(const BIGNUM* scalar) {
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT* point = EC_POINT_new(group);
    const bool ok = EC_POINT_mul(group, point, scalar, nullptr, nullptr, nullptr) == 1;
    EC_POINT_free(point);
    EC_GROUP_free(group);
    return ok;
}

std::string key_type_name(EVP_PKEY* key) {
    if (EVP_PKEY_get_base_id(key) == EVP_PKEY_EC) {
        return "ec";
    }
    if (EVP_PKEY_is_a(key, "EC")) {
        EC_KEY* ec = EVP_PKEY_get1_EC_KEY(key);
        EC_KEY_free(ec);
        return "ec-provider";
    }
    return "other";
}

void param_encoding(EVP_PKEY_CTX* ctx) {
    EVP_PKEY_CTX_set_ec_param_enc(ctx, OPENSSL_EC_NAMED_CURVE);
}
