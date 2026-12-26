// OpenSSL 3.x ECDSA and bare EC key generation. Under the Go/.NET scope both are EC: an EC key-type marker
// (EVP_PKEY_EC, "EC", EVP_EC_gen, set_ec_paramgen_curve_nid, EC_KEY_new_by_curve_name, ...) is a usage on its own, with
// or without a sign/derive call next to it. ECDSA_* low-level functions name the scheme themselves; the EVP signature
// names "ECDSA" / "ECDSA-SHA256" (aliases "ECDSA-SHA2-256", "ecdsa-with-SHA256", OID 1.2.840.10045.4.3.2,
// case-insensitive) go to EVP_SIGNATURE_fetch (3.0+) and EVP_PKEY_sign_message_init (3.4+).
// EVP_DigestSign* / EVP_PKEY_sign / EVP_PKEY_verify are key-type agnostic: they are EC only through the marker.
// Expected EncryptionAlgorithm usages:
//   EC | ecdsa_sign_evp            | EVP_EC_gen "P-256"                                  | Curve=P-256 CryptoFunction=keygen (EVP_DigestSign is generic)
//   EC | ecdsa_lowlevel            | EC_KEY_new_by_curve_name NID_secp384r1 / EC_KEY_generate_key | Curve=secp384r1 CryptoFunction=keygen
//   EC | ecdsa_lowlevel            | ECDSA_do_sign / ECDSA_sign                          | Curve=secp384r1 CryptoFunction=sign
//   EC | ecdsa_lowlevel            | ECDSA_do_verify / ECDSA_verify                      | Curve=secp384r1 CryptoFunction=verify
//   EC | ecdsa_sign_caller_key     | ECDSA_do_sign                                       | Curve not visible (key from caller) CryptoFunction=sign
//   EC | bare_ec_keygen            | EVP_EC_gen "secp384r1"                              | Curve=secp384r1 CryptoFunction=keygen (PEM_write_PrivateKey is I/O)
//   EC | bare_ec_key_legacy        | EC_KEY_new_by_curve_name NID_X9_62_prime256v1 / EC_KEY_generate_key | Curve=prime256v1 CryptoFunction=keygen
//   EC | bare_ec_key_set_group     | EC_KEY_set_group (EC_GROUP_new_by_curve_name NID_brainpoolP384r1) / EC_KEY_generate_key | Curve=brainpoolP384r1 CryptoFunction=keygen
//   EC | q_keygen_p384             | EVP_PKEY_Q_keygen "EC" "P-384"                      | Curve=P-384 CryptoFunction=keygen
//   EC | keygen_by_id_nid          | EVP_PKEY_CTX_new_id EVP_PKEY_EC + EVP_PKEY_CTX_set_ec_paramgen_curve_nid NID_secp521r1 | Curve=secp521r1 CryptoFunction=keygen
//   EC | keygen_by_name_group      | EVP_PKEY_CTX_new_from_name "EC" + EVP_PKEY_CTX_set_group_name "secp256k1" | Curve=secp256k1 CryptoFunction=keygen
//   EC | keygen_oid_alias          | EVP_PKEY_CTX_new_from_name "id-ecPublicKey"         | Curve=prime256v1 (OSSL_PKEY_PARAM_GROUP_NAME) CryptoFunction=keygen
//   EC | ecdsa_fetch_sign          | EVP_SIGNATURE_fetch "ECDSA"                         | Curve not visible CryptoFunction=sign
//   EC | ecdsa_sign_message        | EVP_SIGNATURE_fetch "ECDSA-SHA256" (+ EVP_PKEY_sign_message_init, 3.4+) | Curve not visible CryptoFunction=sign
//   EC | EcdsaKey::generate        | EVP_EC_gen kEcdsaCurve="P-521" (static constexpr) in a std::unique_ptr wrapper | Curve=P-521 CryptoFunction=keygen
// Expected NOT detected:
//   EVP_DigestSignInit / EVP_DigestSign with a key from the caller (sign_unknown_key) | key type not visible statically
//   PEM_write_PrivateKey / EVP_PKEY_free                                               | key I/O and cleanup, not a use

#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/pem.h>

#include <cstdio>
#include <memory>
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

ECDSA_SIG* ecdsa_sign_caller_key(const unsigned char digest[32], EC_KEY* key) {
    return ECDSA_do_sign(digest, 32, key);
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

EC_KEY* bare_ec_key_set_group() {
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_brainpoolP384r1);
    EC_KEY* key = EC_KEY_new();
    EC_KEY_set_group(key, group);
    EC_KEY_generate_key(key);
    EC_GROUP_free(group);
    return key;
}

EVP_PKEY* q_keygen_p384() {
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384");
}

EVP_PKEY* keygen_by_id_nid() {
    EVP_PKEY* key = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp521r1);
    EVP_PKEY_keygen(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* keygen_by_name_group() {
    EVP_PKEY* key = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_group_name(ctx, "secp256k1");
    EVP_PKEY_generate(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* keygen_oid_alias() {
    EVP_PKEY* key = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "id-ecPublicKey", nullptr);
    char group[] = "prime256v1";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0), OSSL_PARAM_END};
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_params(ctx, params);
    EVP_PKEY_generate(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

std::vector<unsigned char> ecdsa_fetch_sign(EVP_PKEY* key, const unsigned char digest[32]) {
    EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(nullptr, "ECDSA", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    EVP_PKEY_sign_init_ex2(ctx, alg, nullptr);
    size_t siglen = 0;
    EVP_PKEY_sign(ctx, nullptr, &siglen, digest, 32);
    std::vector<unsigned char> sig(siglen);
    EVP_PKEY_sign(ctx, sig.data(), &siglen, digest, 32);
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return sig;
}

std::vector<unsigned char> ecdsa_sign_message(EVP_PKEY* key, const unsigned char* msg, size_t msglen) {
    EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(nullptr, "ECDSA-SHA256", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    EVP_PKEY_sign_message_init(ctx, alg, nullptr);
    EVP_PKEY_sign_message_update(ctx, msg, msglen);
    size_t siglen = 0;
    EVP_PKEY_sign_message_final(ctx, nullptr, &siglen);
    std::vector<unsigned char> sig(siglen);
    EVP_PKEY_sign_message_final(ctx, sig.data(), &siglen);
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return sig;
}

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};

class EcdsaKey {
public:
    static constexpr const char* kEcdsaCurve = "P-521";

    static EcdsaKey generate() {
        EcdsaKey key;
        key.key_.reset(EVP_EC_gen(kEcdsaCurve));
        return key;
    }

private:
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> key_;
};

std::vector<unsigned char> sign_unknown_key(EVP_PKEY* key, const unsigned char* msg, size_t msglen) {
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, key);
    size_t siglen = 0;
    EVP_DigestSign(md, nullptr, &siglen, msg, msglen);
    std::vector<unsigned char> sig(siglen);
    EVP_DigestSign(md, sig.data(), &siglen, msg, msglen);
    EVP_MD_CTX_free(md);
    return sig;
}
