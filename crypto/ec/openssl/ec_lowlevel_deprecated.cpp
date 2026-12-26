// OpenSSL low-level EC_KEY / ECDH API: deprecated since 3.0 (OSSL_DEPRECATEDIN_3_0) but still present in 3.5 and in
// LibreSSL/BoringSSL, and still very common in real code. ECDH is named by the function itself (ECDH_compute_key,
// ECDH_KDF_X9_62); the curve is a NID passed to EC_KEY_new_by_curve_name / EC_GROUP_new_by_curve_name in the same
// function (or a NID resolved from a name with OBJ_sn2nid / EC_curve_nist2nid).
// <openssl/ecdh.h> is a stub that only includes <openssl/ec.h>; both include paths occur in the wild.
// Expected EncryptionAlgorithm usages:
//   EC | ecdh_compute_p256         | ECDH_compute_key                                    | Curve=prime256v1 (from EC_KEY_new_by_curve_name NID_X9_62_prime256v1)
//   EC | ecdh_compute_with_kdf     | ECDH_compute_key (KDF callback) + EC_GROUP_new_by_curve_name NID_secp384r1 | Curve=secp384r1
//   EC | ecdh_x963_kdf             | ECDH_KDF_X9_62                                      | X9.63 KDF exists only for ECDH (curve not visible)
//   EC | ecdh_cofactor_flag        | EC_KEY_set_flags EC_FLAG_COFACTOR_ECDH              | ECDH-only flag; Curve=secp521r1 via EC_curve_nist2nid("P-521")
//   EC | ecdh_legacy_evp_assign    | EVP_PKEY_assign_EC_KEY + EVP_PKEY_derive            | Curve=secp256k1 (NID via OBJ_sn2nid("secp256k1"))
//   EC | ComputeFn                 | ECDH_compute_key as a function pointer value        | identifier reference, no call
//   Each function above except ecdh_x963_kdf and ComputeFn also creates the key with EC_KEY_new_by_curve_name / EC_KEY_set_group +
//   EC_KEY_generate_key. Those are EC usages on their own now (bare EC keygen, see ecdsa_openssl.cpp); in these functions they are
//   the same usage as the ECDH call (CryptoFunction=keygen,keyagree), not a second one.
// Expected NOT detected:
//   EC_GROUP_new_by_curve_name alone / EC_POINT_mul (raw point arithmetic, see not_ec.cpp) | curve object, no EC key created

#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/sha.h>

#include <vector>

std::vector<unsigned char> ecdh_compute_p256(const EC_POINT* peer_point) {
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(key);
    std::vector<unsigned char> secret(32);
    const int len = ECDH_compute_key(secret.data(), secret.size(), peer_point, key, nullptr);
    secret.resize(len > 0 ? static_cast<size_t>(len) : 0);
    EC_KEY_free(key);
    return secret;
}

static void* sha256_kdf(const void* in, size_t inlen, void* out, size_t* outlen) {
    if (*outlen < SHA256_DIGEST_LENGTH) {
        return nullptr;
    }
    *outlen = SHA256_DIGEST_LENGTH;
    return SHA256(static_cast<const unsigned char*>(in), inlen, static_cast<unsigned char*>(out));
}

std::vector<unsigned char> ecdh_compute_with_kdf(const EC_POINT* peer_point) {
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
    EC_KEY* key = EC_KEY_new();
    EC_KEY_set_group(key, group);
    EC_KEY_generate_key(key);
    std::vector<unsigned char> secret(SHA256_DIGEST_LENGTH);
    ECDH_compute_key(secret.data(), secret.size(), peer_point, key, sha256_kdf);
    EC_KEY_free(key);
    EC_GROUP_free(group);
    return secret;
}

bool ecdh_x963_kdf(const unsigned char* z, size_t zlen, unsigned char* out, size_t outlen) {
    return ECDH_KDF_X9_62(out, outlen, z, zlen, nullptr, 0, EVP_sha256()) == 1;
}

EC_KEY* ecdh_cofactor_flag() {
    EC_KEY* key = EC_KEY_new_by_curve_name(EC_curve_nist2nid("P-521"));
    EC_KEY_set_flags(key, EC_FLAG_COFACTOR_ECDH);
    EC_KEY_generate_key(key);
    return key;
}

std::vector<unsigned char> ecdh_legacy_evp_assign(EVP_PKEY* peer) {
    EC_KEY* ec = EC_KEY_new_by_curve_name(OBJ_sn2nid("secp256k1"));
    EC_KEY_generate_key(ec);
    EVP_PKEY* own = EVP_PKEY_new();
    EVP_PKEY_assign_EC_KEY(own, ec);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own, nullptr);
    size_t len = 0;
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);
    EVP_PKEY_derive(ctx, nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx, secret.data(), &len);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(own);
    return secret;
}

using ComputeFn = int (*)(void*, size_t, const EC_POINT*, const EC_KEY*,
                          void* (*)(const void*, size_t, void*, size_t*));
ComputeFn kEcdhCompute = ECDH_compute_key;
