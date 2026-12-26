// OpenSSL 3.x EVP: ECDH over NIST / SEC / Brainpool curves. EC is NOT named by the derive call
// (EVP_PKEY_derive is the same call for DH, ECDH, X25519, X448). It is named by:
//   (a) ECDH-only symbols: EVP_PKEY_CTX_set_ecdh_cofactor_mode, EVP_PKEY_CTX_set_ecdh_kdf_type / _md / _outlen /
//       set0_ecdh_kdf_ukm, EVP_PKEY_ECDH_KDF_X9_63, OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, EVP_KEYEXCH_fetch "ECDH";
//   (b) an EC key-type marker, which is an EC usage on its own under the Go/.NET scope (ECDSA and bare EC keygen are EC
//       too, see ecdsa_openssl.cpp): EVP_PKEY_EC or "EC" (aliases "id-ecPublicKey", "1.2.840.10045.2.1",
//       case-insensitive) as the key-type argument of a keygen/ctx call, EVP_EC_gen(curve),
//       EVP_PKEY_CTX_set_ec_paramgen_curve_nid(NID_...), or an EC curve name given to EVP_PKEY_CTX_set_group_name /
//       OSSL_PKEY_PARAM_GROUP_NAME. The derive in the same function only adds CryptoFunction=keyagree;
//   (c) the one case that still needs a same-function gate: a derive whose only EC evidence is a type test on a caller
//       key (EVP_PKEY_is_a(key, "EC"), EVP_PKEY_get_base_id(key) == EVP_PKEY_EC). The type test alone is not a usage.
// Curve names: NIST names are matched case-sensitively ("P-256", "P-384", "P-521", "P-224", "P-192", "K-283", "B-283"
// ...); short names case-insensitively ("prime256v1", "secp384r1", "secp521r1", "secp256k1", "brainpoolP256r1"...).
// Expected EncryptionAlgorithm usages:
//   EC | ecdh_quick_p256           | EVP_EC_gen "P-256"                                  | Curve=P-256 CryptoFunction=keygen,keyagree (EVP_EC_gen is a macro for EVP_PKEY_Q_keygen(.., "EC", curve))
//   EC | ecdh_q_keygen_secp384r1   | EVP_PKEY_Q_keygen "EC" "secp384r1"                  | Curve=secp384r1 (-> P-384) CryptoFunction=keygen,keyagree
//   EC | ecdh_paramgen_nid         | EVP_PKEY_CTX_new_id EVP_PKEY_EC + set_ec_paramgen_curve_nid NID_X9_62_prime256v1 | Curve=prime256v1 (-> P-256) CryptoFunction=keygen,keyagree
//   EC | ecdh_from_name_group      | EVP_PKEY_CTX_new_from_name "EC" + EVP_PKEY_CTX_set_group_name "brainpoolP256r1" | Curve=brainpoolP256r1 CryptoFunction=keygen,keyagree
//   EC | ecdh_params_group         | EVP_PKEY_CTX_new_from_name "EC" + OSSL_PKEY_PARAM_GROUP_NAME "secp256k1" | Curve=secp256k1 CryptoFunction=keygen,keyagree
//   EC | ecdh_cofactor_x963        | EVP_PKEY_CTX_set_ecdh_cofactor_mode / set_ecdh_kdf_type EVP_PKEY_ECDH_KDF_X9_63 / set_ecdh_kdf_md | ECDH-only symbols; Curve from the peer key (not visible)
//   EC | ecdh_cofactor_param       | OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE ("ecdh-cofactor-mode") | ECDH-only param name
//   EC | ecdh_fetch_exchange       | EVP_KEYEXCH_fetch "ECDH"                           | -
//   EC | EcdhParty::EcdhParty      | EVP_PKEY_Q_keygen "EC" kCurve="P-521" (static constexpr) | Curve=P-521 CryptoFunction=keygen (no longer depends on the derive in agree())
//   EC | ecdh_with_is_a            | EVP_PKEY_is_a(key, "EC") + EVP_PKEY_derive         | Curve not visible (key from caller); gated case (c)
// Expected NOT detected:
//   EVP_PKEY_derive with a key loaded from PEM and no EC marker (derive_unknown_key) | key type not visible statically
//   EVP_PKEY_CTX_new_from_pkey                                                        | key-type agnostic

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <openssl/pem.h>

#include <cstdio>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {

struct PkeyDeleter {
    void operator()(EVP_PKEY* key) const { EVP_PKEY_free(key); }
};
struct PkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* ctx) const { EVP_PKEY_CTX_free(ctx); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, PkeyCtxDeleter>;

}  // namespace

std::vector<unsigned char> ecdh_quick_p256(EVP_PKEY* peer) {
    PkeyPtr own(EVP_EC_gen("P-256"));
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own.get(), nullptr));
    size_t len = 0;
    EVP_PKEY_derive_init(ctx.get());
    EVP_PKEY_derive_set_peer(ctx.get(), peer);
    EVP_PKEY_derive(ctx.get(), nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    return secret;
}

std::vector<unsigned char> ecdh_q_keygen_secp384r1(EVP_PKEY* peer) {
    auto own = PkeyPtr(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp384r1"));
    auto ctx = PkeyCtxPtr(EVP_PKEY_CTX_new_from_pkey(nullptr, own.get(), nullptr));
    size_t len = 48;
    std::vector<unsigned char> secret(len);
    if (EVP_PKEY_derive_init(ctx.get()) <= 0 || EVP_PKEY_derive_set_peer_ex(ctx.get(), peer, 1) <= 0 ||
        EVP_PKEY_derive(ctx.get(), secret.data(), &len) <= 0) {
        throw std::runtime_error("ecdh");
    }
    return secret;
}

std::vector<unsigned char> ecdh_paramgen_nid(EVP_PKEY* peer) {
    EVP_PKEY* params = nullptr;
    EVP_PKEY* own = nullptr;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY_paramgen_init(pctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1);
    EVP_PKEY_paramgen(pctx, &params);
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new(params, nullptr);
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_keygen(kctx, &own);

    EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new(own, nullptr);
    size_t len = 0;
    EVP_PKEY_derive_init(dctx);
    EVP_PKEY_derive_set_peer(dctx, peer);
    EVP_PKEY_derive(dctx, nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(dctx, secret.data(), &len);

    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(own);
    EVP_PKEY_free(params);
    return secret;
}

std::vector<unsigned char> ecdh_from_name_group(OSSL_LIB_CTX* libctx, EVP_PKEY* peer) {
    EVP_PKEY* raw = nullptr;
    PkeyCtxPtr gen(EVP_PKEY_CTX_new_from_name(libctx, "EC", nullptr));
    EVP_PKEY_keygen_init(gen.get());
    EVP_PKEY_CTX_set_group_name(gen.get(), "brainpoolP256r1");
    EVP_PKEY_generate(gen.get(), &raw);
    PkeyPtr own(raw);

    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(libctx, own.get(), nullptr));
    size_t len = 32;
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive_init(ctx.get());
    EVP_PKEY_derive_set_peer(ctx.get(), peer);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    return secret;
}

std::vector<unsigned char> ecdh_params_group(EVP_PKEY* peer) {
    char group[] = "secp256k1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY* raw = nullptr;
    PkeyCtxPtr gen(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY_keygen_init(gen.get());
    EVP_PKEY_CTX_set_params(gen.get(), params);
    EVP_PKEY_generate(gen.get(), &raw);
    PkeyPtr own(raw);

    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own.get(), nullptr));
    size_t len = 32;
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive_init(ctx.get());
    EVP_PKEY_derive_set_peer(ctx.get(), peer);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    return secret;
}

std::vector<unsigned char> ecdh_cofactor_x963(EVP_PKEY* own, EVP_PKEY* peer) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr));
    EVP_PKEY_derive_init(ctx.get());
    EVP_PKEY_CTX_set_ecdh_cofactor_mode(ctx.get(), 1);
    EVP_PKEY_CTX_set_ecdh_kdf_type(ctx.get(), EVP_PKEY_ECDH_KDF_X9_63);
    EVP_PKEY_CTX_set_ecdh_kdf_md(ctx.get(), EVP_sha256());
    EVP_PKEY_CTX_set_ecdh_kdf_outlen(ctx.get(), 32);
    EVP_PKEY_derive_set_peer(ctx.get(), peer);
    size_t len = 32;
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    return secret;
}

std::vector<unsigned char> ecdh_cofactor_param(EVP_PKEY* own, EVP_PKEY* peer) {
    int cofactor = 1;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_EXCHANGE_PARAM_EC_ECDH_COFACTOR_MODE, &cofactor),
        OSSL_PARAM_construct_end(),
    };
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr));
    EVP_PKEY_derive_init_ex(ctx.get(), params);
    EVP_PKEY_derive_set_peer(ctx.get(), peer);
    size_t len = 0;
    EVP_PKEY_derive(ctx.get(), nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    return secret;
}

bool ecdh_fetch_exchange() {
    EVP_KEYEXCH* exchange = EVP_KEYEXCH_fetch(nullptr, "ECDH", nullptr);
    const bool available = exchange != nullptr;
    EVP_KEYEXCH_free(exchange);
    return available;
}

class EcdhParty {
public:
    static constexpr const char* kCurve = "P-521";

    EcdhParty() : key_(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", kCurve)) {}

    std::vector<unsigned char> agree(EVP_PKEY* peer) const {
        PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key_.get(), nullptr));
        size_t len = 66;
        std::vector<unsigned char> secret(len);
        EVP_PKEY_derive_init(ctx.get());
        EVP_PKEY_derive_set_peer(ctx.get(), peer);
        EVP_PKEY_derive(ctx.get(), secret.data(), &len);
        return secret;
    }

private:
    PkeyPtr key_;
};

std::vector<unsigned char> ecdh_with_is_a(EVP_PKEY* own, EVP_PKEY* peer) {
    if (!EVP_PKEY_is_a(own, "EC")) {
        throw std::invalid_argument("not an EC key");
    }
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr));
    size_t len = 0;
    EVP_PKEY_derive_init(ctx.get());
    EVP_PKEY_derive_set_peer(ctx.get(), peer);
    EVP_PKEY_derive(ctx.get(), nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    return secret;
}

std::vector<unsigned char> derive_unknown_key(FILE* pem, EVP_PKEY* peer) {
    PkeyPtr own(PEM_read_PrivateKey(pem, nullptr, nullptr, nullptr));
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own.get(), nullptr));
    size_t len = 0;
    EVP_PKEY_derive_init(ctx.get());
    EVP_PKEY_derive_set_peer(ctx.get(), peer);
    EVP_PKEY_derive(ctx.get(), nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    return secret;
}
