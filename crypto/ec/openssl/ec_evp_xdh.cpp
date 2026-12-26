// OpenSSL 3.x EVP: X25519 / X448 key agreement (RFC 7748). X25519 and X448 keys can only do key agreement (no
// signing, no encryption), so the key type alone names the use: parity with Java/Kotlin/Scala/Node "XDH Key Exchange"
// and Python X25519/X448 configs (algorithm=EC, Curve=X25519|X448).
// The key type is named by an int constant (EVP_PKEY_X25519 = NID_X25519) or by a provider name string
// ("X25519" / "X448", case-insensitive, OID aliases "1.3.101.110" / "1.3.101.111").
// Expected EncryptionAlgorithm usages:
//   EC | keygen_by_id              | EVP_PKEY_CTX_new_id EVP_PKEY_X25519                 | Curve=X25519
//   EC | keygen_by_name            | EVP_PKEY_CTX_new_from_name "X448"                   | Curve=X448
//   EC | keygen_quick              | EVP_PKEY_Q_keygen "X25519"                          | Curve=X25519
//   EC | keygen_quick_lowercase    | EVP_PKEY_Q_keygen "x448"                            | Curve=X448 (provider names are case-insensitive)
//   EC | load_raw_keys             | EVP_PKEY_new_raw_private_key EVP_PKEY_X25519        | Curve=X25519
//   EC | load_raw_keys             | EVP_PKEY_new_raw_public_key EVP_PKEY_X25519         | Curve=X25519
//   EC | load_raw_keys_ex          | EVP_PKEY_new_raw_private_key_ex "X448"              | Curve=X448
//   EC | load_raw_keys_ex          | EVP_PKEY_new_raw_public_key_ex "X448"               | Curve=X448
//   EC | fetch_exchange            | EVP_KEYEXCH_fetch "X25519"                          | Curve=X25519
//   EC | XdhKey::generate          | EVP_PKEY_Q_keygen kXdhAlgorithm="X25519" (constexpr) | Curve=X25519 (unique_ptr wrapper, auto)
//   EC | dhkem_x25519              | EVP_PKEY_CTX_set_kem_op OSSL_KEM_PARAM_OPERATION_DHKEM ("DHKEM") | Curve not visible here (OpenSSL
//      |                           |   implements DHKEM only for EC/X25519/X448 keys, so "DHKEM" alone means EC; parity Java KEM "DHKEM")
// Expected NOT detected:
//   EVP_PKEY_derive_init / EVP_PKEY_derive_set_peer / EVP_PKEY_derive | key-type agnostic; the usage is the key type above
//   EVP_PKEY_get_raw_public_key                                       | key-type agnostic accessor

#include <openssl/core_names.h>
#include <openssl/evp.h>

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

std::vector<unsigned char> derive(EVP_PKEY* own, EVP_PKEY* peer) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr));
    size_t len = 0;
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 || EVP_PKEY_derive_set_peer(ctx.get(), peer) <= 0 ||
        EVP_PKEY_derive(ctx.get(), nullptr, &len) <= 0) {
        throw std::runtime_error("derive");
    }
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx.get(), secret.data(), &len);
    secret.resize(len);
    return secret;
}

}  // namespace

EVP_PKEY* keygen_by_id() {
    EVP_PKEY* key = nullptr;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (ctx != nullptr && EVP_PKEY_keygen_init(ctx) > 0) {
        EVP_PKEY_keygen(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* keygen_by_name(OSSL_LIB_CTX* libctx) {
    EVP_PKEY* key = nullptr;
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(libctx, "X448", nullptr));
    if (ctx && EVP_PKEY_keygen_init(ctx.get()) > 0) {
        EVP_PKEY_generate(ctx.get(), &key);
    }
    return key;
}

std::vector<unsigned char> keygen_quick(EVP_PKEY* peer) {
    PkeyPtr own(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
    return derive(own.get(), peer);
}

EVP_PKEY* keygen_quick_lowercase() {
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "x448");
}

std::vector<unsigned char> load_raw_keys(const unsigned char priv[32], const unsigned char peer_pub[32]) {
    PkeyPtr own(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv, 32));
    PkeyPtr peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub, 32));
    return derive(own.get(), peer.get());
}

std::vector<unsigned char> load_raw_keys_ex(OSSL_LIB_CTX* libctx, const unsigned char priv[56],
                                            const unsigned char peer_pub[56]) {
    PkeyPtr own(EVP_PKEY_new_raw_private_key_ex(libctx, "X448", nullptr, priv, 56));
    PkeyPtr peer(EVP_PKEY_new_raw_public_key_ex(libctx, "X448", nullptr, peer_pub, 56));
    return derive(own.get(), peer.get());
}

bool fetch_exchange(OSSL_LIB_CTX* libctx) {
    EVP_KEYEXCH* exchange = EVP_KEYEXCH_fetch(libctx, "X25519", nullptr);
    const bool available = exchange != nullptr;
    EVP_KEYEXCH_free(exchange);
    return available;
}

class XdhKey {
public:
    static constexpr const char* kXdhAlgorithm = "X25519";

    static XdhKey generate() {
        auto key = PkeyPtr(EVP_PKEY_Q_keygen(nullptr, nullptr, kXdhAlgorithm));
        return XdhKey(std::move(key));
    }

    std::vector<unsigned char> agree(const XdhKey& peer) const { return derive(key_.get(), peer.key_.get()); }

private:
    explicit XdhKey(PkeyPtr key) : key_(std::move(key)) {}
    PkeyPtr key_;
};

// RFC 9180 DHKEM over X25519 as a raw KEM (no HPKE AEAD), OpenSSL 3.2+.
std::vector<unsigned char> dhkem_x25519(EVP_PKEY* recipient_public, std::vector<unsigned char>& enc) {
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, recipient_public, nullptr));
    size_t enc_len = 0;
    size_t secret_len = 0;
    if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) <= 0 ||
        EVP_PKEY_CTX_set_kem_op(ctx.get(), OSSL_KEM_PARAM_OPERATION_DHKEM) <= 0 ||
        EVP_PKEY_encapsulate(ctx.get(), nullptr, &enc_len, nullptr, &secret_len) <= 0) {
        throw std::runtime_error("dhkem");
    }
    enc.resize(enc_len);
    std::vector<unsigned char> secret(secret_len);
    EVP_PKEY_encapsulate(ctx.get(), enc.data(), &enc_len, secret.data(), &secret_len);
    return secret;
}
